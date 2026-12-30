from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import install
import resource_config
import resource_dispatch as dispatch
import resource_park as park
import resource_runtime as rt
import test_dispatch


class Release(unittest.TestCase):
    def test_clean_install_is_bound_to_a_new_instance(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory).resolve()
            old=root/"old";new=root/"new"
            install.manage("install",old)
            before=tuple(sorted(old.rglob("*")))
            for target,confirmation in ((old,old),(old/"child",old/"child"),(new,old),(new,None)):
                with self.subTest(target=target,confirmation=confirmation), \
                     patch.object(install.pkg,"target_ok",side_effect=AssertionError("read artifact")), \
                     self.assertRaises((ValueError,FileExistsError)):
                    install.manage("initialize",target,artifact=root/"unused",confirm_instance=confirmation)
            with self.assertRaises(ValueError):
                install.manage("upgrade-protected-compatible",old)
            self.assertFalse(new.exists())
            self.assertEqual(tuple(sorted(old.rglob("*"))),before)

    def test_offline_lifecycle(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory).resolve() / "private"
            run = lambda action: install.manage(action, home)
            run("install")
            binary = home / ".local/bin"
            first = binary.resolve()
            self.assertTrue((first / "resource_owned_helper.py").is_file())
            self.assertFalse((first / "resource-owned-helper").exists())
            # New flat runtime imports the observational helper module, but
            # never exposes the protected-only launch marker.
            probe = subprocess.run([sys.executable, "-B", "-c", "import resource_recovery"],
                                   cwd=first, env={"HOME": str(home)}, capture_output=True)
            self.assertEqual(probe.returncode, 0, probe.stderr.decode())
            cfg = resource_config.load_config(home)
            self.assertEqual(cfg.paths.pueue, home / "private-client")
            state = cfg.paths.state_dir / "existing"
            state.write_bytes(b"unchanged")
            with self.assertRaises(FileExistsError):
                run("install")
            run("doctor")
            run("upgrade")
            self.assertNotEqual(first, binary.resolve())
            install.manage("rollback", home, first.name)
            self.assertEqual(first, binary.resolve())
            run("uninstall")
            self.assertFalse(binary.is_symlink())
            self.assertEqual(state.read_bytes(), b"unchanged")
            self.assertEqual(resource_config.load_config(home), cfg)

    def test_protected_activation_presence_fences_all_switches(self):
        # Synthetic private legacy generations only, no daemon or actual
        # Keychain. Contents and entry type do not weaken denial evidence.
        for shape in ("marker","root","both","malformed","dangling-marker",
                      "dangling-root","partial-root","unknown"):
            with self.subTest(shape=shape), tempfile.TemporaryDirectory() as directory:
                home=Path(directory).resolve()/"private"
                install.manage("install",home)
                link=home/".local/bin";old=link.resolve()
                install.manage("upgrade",home);current=link.resolve()
                state=home/".local/state";marker=state/"resource-protected-delivery-v1.json"
                root=state/"resource-protected-v1"
                if shape in ("marker","both","malformed"):marker.write_bytes(b"{}" if shape!="malformed" else b"invalid")
                if shape in ("root","both"):root.mkdir(mode=0o700)
                if shape=="dangling-marker":marker.symlink_to(state/"absent")
                if shape=="dangling-root":root.symlink_to(state/"absent")
                if shape=="partial-root":root.write_bytes(b"incomplete")
                real_stat=os.stat
                def observed(name,*args,**kwargs):
                    if shape=="unknown" and name==marker.name and kwargs.get("dir_fd") is not None:
                        raise PermissionError("synthetic unavailable observation")
                    return real_stat(name,*args,**kwargs)
                names=lambda p:set(x.name for x in p.iterdir())
                before=(names(state),names(home/".local"),names(home/".local/admission-versions"))
                with patch.object(install.os,"stat",side_effect=observed):
                    for action,generation in (("upgrade",None),("rollback",old.name),("uninstall",None)):
                        with self.subTest(action=action),self.assertRaisesRegex(ValueError,"protected state"):
                            install.manage(action,home,generation)
                        self.assertEqual(link.resolve(),current)
                        self.assertEqual(before,(names(state),names(home/".local"),names(home/".local/admission-versions")))
                    # Verified generations also run the actual offline
                    # package guard before taking/writing any switch gate.
                    with self.assertRaisesRegex(ValueError,"protected state"):
                        with install.offline_package_guard(home):self.fail("protected switch admitted")
                    self.assertEqual(before,(names(state),names(home/".local"),names(home/".local/admission-versions")))

    def test_doctor_custody_metadata_only(self):
        import json
        with tempfile.TemporaryDirectory() as directory:
            home=Path(directory).resolve()/"private";install.manage("install",home)
            state=home/".local/state";root=state/"resource-protected-v1"
            marker=state/"resource-protected-delivery-v1.json"
            self.assertEqual(install.custody_status(home),"NOT_PREPARED")
            root.mkdir(mode=0o700);cust=root/"custody";cust.mkdir(mode=0o700)
            self.assertEqual(install.custody_status(home),"PREPARED_INACTIVE")
            key=cust/"keys-v1.json";key.write_bytes(b"synthetic never read");key.chmod(0o600)
            self.assertEqual(install.custody_status(home),"PARTIAL_HELD")
            marker.write_text('{"schema":1,"helper_sha256":"old"}');marker.chmod(0o600)
            self.assertEqual(install.custody_status(home),"OLD_OR_UNKNOWN_PROVIDER_HELD")
            marker.write_text(json.dumps({"schema":2,"provider":"file","deployment":"a"*32,
                "manager_config":"b"*64,"queue_config":"c"*64,"key_file_sha256":"d"*64}))
            with patch.object(install.pkg,"private_file",wraps=install.pkg.private_file) as read:
                self.assertEqual(install.custody_status(home),"FILE_PRESENT_RUNTIME_VERIFICATION_REQUIRED")
                self.assertNotIn(key,[call.args[0] for call in read.call_args_list])
            key.chmod(0o640)
            self.assertEqual(install.custody_status(home),"FILE_METADATA_HELD")

    def test_installed_runtime_requires_active_private_namespace(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            home = root / "private"
            install.manage("install", home)
            version = (home / ".local/bin").resolve()

            def probe(selected):
                return subprocess.run([sys.executable, "-c", "import resource_runtime"],
                                      cwd=version, env={"HOME": str(selected)}, umask=0o022,
                                      capture_output=True).returncode
            self.assertEqual(probe(home), 0)
            self.assertEqual(probe(root), 75)
            install.manage("doctor", home)
            install.manage("upgrade", home)
            self.assertEqual(probe(home), 75)
            install.manage("rollback", home, version.name)
            cfg = home / ".config/pueue-admission/config.json"
            cfg.write_text('{"version":1}')
            self.assertEqual(probe(home), 75)
            cfg.unlink()
            self.assertEqual(probe(home), 75)

    def test_missing_module_cannot_be_activated(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory).resolve() / "private"
            install.manage("install", home)
            version = (home / ".local/bin").resolve()
            (version / "resource_recovery.py").unlink()
            with self.assertRaises(ValueError):
                install.manage("doctor", home)
            with patch.object(install, "SOURCE", version), self.assertRaises(FileNotFoundError):
                install.manage("install", home.parent / "incomplete")
            self.assertFalse((home.parent / "incomplete/.local/bin").is_symlink())

    def test_foreign_changes_block_upgrade(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory).resolve() / "private"
            install.manage("install", home)
            script = home / ".local/bin/resource-submit"
            script.write_bytes(b"edited")
            with self.assertRaises(ValueError):
                install.manage("upgrade", home)
            self.assertEqual(script.read_bytes(), b"edited")

    def test_bounded_backfill_and_release(self):
        state, records = test_dispatch.Dispatch().fixture()
        sample = (40, 1, (1, 1))
        with patch.object(rt, "compatible", side_effect=lambda x, y: x != y):
            for i in range(3, 11):
                self.assertEqual(dispatch.choose(state, records, [("unit", 64, "/busy")], sample), "2")
                task = dict(state["tasks"]["2"], created_at=str(i), status={"Done": {"result": "Success"}})
                state["tasks"][str(i)] = task
                records[str(i)] = {"created": i, "phase": "dispatched", "fingerprint": dispatch.fingerprint(task)}
            self.assertIsNone(dispatch.choose(state, records, [("unit", 64, "/busy")], sample))
            self.assertEqual(dispatch.choose(state, records, [], sample), "1")

    def test_reservation_and_fresh_conflict(self):
        state, records = test_dispatch.Dispatch().fixture()
        calls = []
        dispatch.dispatch_once(state, records, [], (40, 1, (1, 1)), self.fail,
                               calls.append, refresh=lambda: state, recheck=lambda s: None)
        self.assertFalse(calls)
        state["tasks"]["1"]["status"] = {"Queued": {}}
        self.assertEqual(park.pending_groups(state), set(park.ad.CAP))

    def test_lost_registration_history_fences_installed_intake(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory).resolve() / "private"
            install.manage("install", home)
            state = home / ".local/state"
            root = state / "resource-parked"
            index = state / "resource-registration-index.json"
            with patch.object(rt, "INSTALLED", True), patch.object(park, "ROOT", root), patch.object(park, "INDEX", index):
                self.assertEqual(park.read(), {})
                record = {"id": "1", "phase": "parked", "created": 1, "request_id": "unique",
                          "request_hash": "b"*64, "token": "a"*32, "fingerprint": "c"*64}
                park.save("1", record)
                rt.write_lease(index, park.registration_index({"1": record}))
                self.assertEqual(park.read()["1"], record)
                (root / "1.json").unlink()
                with self.assertRaises(rt.Deferred):
                    park.read()
                root.rmdir()
                with self.assertRaises(FileNotFoundError):
                    park.read()
                self.assertFalse(root.exists())

    def test_package_schema_matches_stock_payload_identity(self):
        import resource_package as package
        import resource_waiting as stock
        launch={"schema":1,"task":"1","created_at":"2026-12-25T01:00:00+00:00",
                "token":"a"*32,"kind":"unit","generation":stock.GEN,
                "owner_pid":123,"supervisor_birth":"fixture-birth","launch_id":"b"*32,
                "native_enqueued_at":"2026-12-25T01:00:01+00:00","native_start":"2026-12-25T01:00:02+00:00"}
        self.assertEqual(package.OUTCOME_GEN,stock.GEN)
        self.assertTrue(package.valid_launch(launch) and stock._valid_identity(launch))
        for field in launch:
            missing={k:v for k,v in launch.items() if k!=field}
            self.assertEqual(package.valid_launch(missing),stock._valid_identity(missing))
            self.assertFalse(package.valid_launch(missing))
        for field,v in (("schema",True),("owner_pid",1),("native_start","unknown"),("task","not-id")):
            bad={**launch,field:v}
            self.assertEqual(package.valid_launch(bad),stock._valid_identity(bad))
            self.assertFalse(package.valid_launch(bad))
        exit={**launch,"child_pid":456,"exit_code":0}
        self.assertTrue(package.valid_exit(exit,launch) and stock._valid_exit(exit,launch))
        for field,v in (("exit_code",0.0),("child_pid",True),("native_start","2026-12-25T01:00:03+00:00")):
            bad={**exit,field:v}
            self.assertEqual(package.valid_exit(bad,launch),stock._valid_exit(bad,launch))
            self.assertFalse(package.valid_exit(bad,launch))

    def test_package_pins_file_provider_and_setup_without_native_helpers(self):
        import io,json,stat,zipfile
        import resource_package as pkg
        required={"resource_file_custody.py","resource-protected-setup","resource_owned_helper.py","resource-owned-helper",
                  "disk-maintenance","resource_maintenance.py","resource-migration-route","resource_migration_route.py","resource_legacy_routing.py",
                  "resource_compatible_upgrade.py","resource_registration_recovery.py",
                  "resource_history_index.py","resource_history_lookup.py","resource_history_cold.py",
                  "resource_history_runtime.py","resource_history_projection.py","resource_history_retirement.py",
                  "resource-history-maintenance","resource_history_maintenance.py","resource_history_remove.py"}
        self.assertTrue(required<=set(pkg.SOURCE_FILES))
        self.assertFalse(any(n.startswith("native/") or n=="resource_keychain.py" for n in pkg.SOURCE_FILES))
        sources={n:("synthetic "+n).encode() for n in pkg.SOURCE_FILES}
        revision="a"*40
        metadata={"schema":2,"version":pkg.VERSION,"target":pkg.TARGET,"revision":revision,
                  "source":pkg.source_record(sources),"wheels":pkg.WHEELS}
        entries={"package.json":pkg.canonical(metadata),**{"source/"+n:v for n,v in sources.items()},
                 **{"wheels/"+n:b"synthetic wheel" for n in pkg.WHEELS}}
        def archive(values,link=None):
            buf=io.BytesIO()
            with zipfile.ZipFile(buf,"w",compression=zipfile.ZIP_STORED) as z:
                for name,value in sorted(values.items()):
                    member=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0))
                    member.create_system=3
                    member.external_attr=((stat.S_IFLNK if name==link else stat.S_IFREG)|0o600)<<16
                    z.writestr(member,value)
            return buf.getvalue()
        # Stub wheel decoding only; real wheel/package assembly and
        # installed dependency verification are separate acceptance checks.
        with patch.object(pkg,"wheel_data",return_value={}):
            good=archive(entries)
            _,result=pkg.parse_artifact(good,pkg.digest(good),revision)
            for n in required:
                self.assertEqual(result[n],sources[n])
                self.assertEqual(metadata["source"][n]["mode"],0o500 if n in pkg.COMMANDS else 0o400)
                self.assertEqual(metadata["source"][n]["sha256"],pkg.digest(sources[n]))
                member="source/"+n
                for bad in (archive({**entries,member:b"changed"}),
                            archive({k:v for k,v in entries.items() if k!=member}),
                            archive(entries,link=member)):
                    with self.assertRaises(ValueError):pkg.parse_artifact(bad,pkg.digest(bad),revision)
            previous={n:sources[n] for n in pkg.RELEASED_SOURCE_FILES}
            previous_meta={**metadata,"version":pkg.LEGACY_VERSION,"source":pkg.source_record(previous)}
            previous_entries={"package.json":pkg.canonical(previous_meta),
                              **{"source/"+n:v for n,v in previous.items()},
                              **{"wheels/"+n:b"synthetic wheel" for n in pkg.WHEELS}}
            old=archive(previous_entries)
            _,old_result=pkg.parse_artifact(old,pkg.digest(old),revision)
            additions=set(pkg.SOURCE_FILES)-set(pkg.RELEASED_SOURCE_FILES)
            self.assertEqual(additions,{"disk-maintenance","resource_maintenance.py","resource-migration-route",
                                        "resource_migration_route.py","resource_legacy_routing.py",
                                        "resource_compatible_upgrade.py","resource_registration_recovery.py","resource_history_index.py",
                                        "resource_history_lookup.py","resource_history_cold.py","resource_history_runtime.py",
                                        "resource_history_projection.py","resource_history_retirement.py",
                  "resource-history-maintenance","resource_history_maintenance.py","resource_history_remove.py"})
            self.assertFalse(additions.intersection(old_result))
            migrated={n:sources[n] for n in pkg.PREVIOUS_ROUTE_SOURCE_FILES}
            migrated_meta={**metadata,"version":pkg.LEGACY_VERSION,"source":pkg.source_record(migrated)}
            migrated_entries={"package.json":pkg.canonical(migrated_meta),**{"source/"+n:v for n,v in migrated.items()},
                              **{"wheels/"+n:b"synthetic wheel" for n in pkg.WHEELS}}
            old_migrated=archive(migrated_entries)
            old_meta,old_files=pkg.parse_artifact(old_migrated,pkg.digest(old_migrated),revision)
            self.assertEqual(old_meta["version"],pkg.LEGACY_VERSION)
            self.assertNotIn("resource_compatible_upgrade.py",old_files)
            # The complete v0.1.2 through v0.1.5 inventories have the same
            # filenames, but each package retains its externally pinned
            # artifact digest, source revision and declared exact version.
            previous_sources={n:sources[n] for n in pkg.PREVIOUS_SOURCE_FILES}
            previous_full_entries={**{"source/"+n:v for n,v in previous_sources.items()},
                                   **{"wheels/"+n:b"synthetic wheel" for n in pkg.WHEELS}}
            for version in (pkg.PREVIOUS_VERSION,pkg.HISTORICAL_UPGRADE_VERSION,
                            pkg.HISTORICAL_PREVIOUS_VERSION,pkg.HISTORICAL_FULL_VERSION):
                previous_meta={**metadata,"version":version,"source":pkg.source_record(previous_sources)}
                previous_archive=archive({**previous_full_entries,"package.json":pkg.canonical(previous_meta)})
                result_meta,result_files=pkg.parse_artifact(previous_archive,pkg.digest(previous_archive),revision)
                self.assertEqual(result_meta["version"],version)
                self.assertEqual(result_files,{**previous_sources,"release.zip":previous_archive})
            # Legacy-only inventories cannot claim a modern version;
            # full modern inventory cannot claim the legacy version, nor
            # can any inventory authorize an unknown version.
            for wrong in (archive({**migrated_entries,"package.json":pkg.canonical({**migrated_meta,"version":pkg.VERSION})}),
                          archive({**migrated_entries,"package.json":pkg.canonical({**migrated_meta,"version":pkg.PREVIOUS_VERSION})}),
                          archive({**entries,"package.json":pkg.canonical({**metadata,"version":pkg.LEGACY_VERSION})}),
                          archive({**entries,"package.json":pkg.canonical({**metadata,"version":"0.1.7"})})):
                with self.assertRaises(ValueError):pkg.parse_artifact(wrong,pkg.digest(wrong),revision)
            # Even a self-consistent manifest may not authorize a partially
            # shipped migration capability, including a maintenance-only or
            # a route-only intermediate inventory.
            for partial in (set(sources)-{"resource_migration_route.py"},
                            set(previous)|{"disk-maintenance","resource_maintenance.py"},
                            set(previous)|{"resource-migration-route","resource_migration_route.py","resource_legacy_routing.py"}):
                subset={n:sources[n] for n in partial}
                bad_meta={**metadata,"source":pkg.source_record(subset)}
                bad=archive({"package.json":pkg.canonical(bad_meta),**{"source/"+n:v for n,v in subset.items()},
                             **{"wheels/"+n:b"synthetic wheel" for n in pkg.WHEELS}})
                with self.assertRaises(ValueError):pkg.parse_artifact(bad,pkg.digest(bad),revision)
            for extra in ("source/native/legacy-helper.c","source/native/../outside.c"):
                bad=archive({**entries,extra:b"unexpected"})
                with self.assertRaises(ValueError):pkg.parse_artifact(bad,pkg.digest(bad),revision)

    def test_deploy_not_parkable(self):
        with self.assertRaises(rt.Deferred):
            park.register_locked("deploy", "deploy", 3072, 15, ["true"], Path("/work"), {}, {})
