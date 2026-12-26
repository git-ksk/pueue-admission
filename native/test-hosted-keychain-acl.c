/* Test-only experiment. Never install, invoke from the product, or run on a
 * developer machine. The guard intentionally requires a hosted CI identity.
 * One AES block is a fixture challenge, not a proposed encryption format. */
#define _DARWIN_C_SOURCE
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <Security/AuthSession.h>
#include <CommonCrypto/CommonCryptor.h>
#include <errno.h>
#include <limits.h>
#include <pwd.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef FIXTURE_VARIANT
#error distinct native fixture identity required
#endif
enum { DENIED=42, BAD_ACL=43, MISSING=44, FAILED=70 };
static const char service[]="invalid.pueueadmission.fixture.hosted-acl.v1";
static const volatile int fixture_variant=FIXTURE_VARIANT;
static const unsigned char phrase[16]={'c','u','s','t','o','d','y','-','f','i','x','t','u','r','e','!'};
static const char *step="runner";
extern char **environ;
#define RELEASE(x) do { if (x) { CFRelease(x); (x)=NULL; } } while (0)
#define CHECK(x) do { if (!(x)) goto out; } while (0)

static const char *role="driver";
static void progress(const char *phase,const char *label) {
    printf("HOSTED_ACL_PROGRESS %s %s.%s\n",phase,role,label);
    fflush(stdout);
}
static int trace_return(const char *label,int result) {
    /* OK means that the API returned, not that access was granted. */
    progress("OK",label);
    return result;
}
#define TRACE(label,operation) (progress("START",label),trace_return(label,(operation)))
static bool report_session(void) {
    SessionAttributeBits attrs=0;
    if (TRACE("session",SessionGetInfo(callerSecuritySession,NULL,&attrs))!=errSecSuccess) return false;
    printf("HOSTED_ACL_SESSION %s %s %s %s\n",role,
           attrs&sessionHasGraphicAccess?"graphical":"headless",
           attrs&sessionIsRemote?"remote":"local",
           attrs&sessionHasTTY?"tty":"no-tty");
    fflush(stdout);
    return true;
}
static void wipe(void *buffer,size_t length) {
    volatile unsigned char *p=buffer;
    while (length--) *p++=0;
}
static bool env_is(const char *name,const char *value) {
    const char *actual=getenv(name);
    return actual && strcmp(actual,value)==0;
}
static bool inside(const char *root,const char *path) {
    size_t n=strlen(root);
    return strncmp(root,path,n)==0 && path[n]=='/' && !strchr(path+n+1,'/');
}
static bool private_root(const char *root) {
    const char *temp=getenv("RUNNER_TEMP");
    struct passwd *pw=getpwuid(geteuid());
    char r[PATH_MAX],t[PATH_MAX];
    struct stat st;
    return geteuid()!=0 && geteuid()==getuid() && pw && strcmp(pw->pw_name,"runner")==0
        && env_is("GITHUB_ACTIONS","true") && env_is("RUNNER_ENVIRONMENT","github-hosted")
        && env_is("RUNNER_OS","macOS") && env_is("RUNNER_ARCH","ARM64")
        && temp && realpath(temp,t) && realpath(root,r) && strcmp(r,root)==0
        && inside(t,r) && strncmp(r+strlen(t)+1,"pueue-kc-ci.",12)==0
        && lstat(r,&st)==0 && S_ISDIR(st.st_mode) && st.st_uid==geteuid() && (st.st_mode&0777)==0700;
}
static bool private_file(const char *root,const char *path) {
    struct stat st;
    return inside(root,path) && lstat(path,&st)==0
        && S_ISREG(st.st_mode) && st.st_uid==geteuid() && st.st_nlink==1 && !(st.st_mode&0022);
}
static bool fixture_database(const char *root,const char *path) {
    if (!private_file(root,path)) return false;
    const char *name=path+strlen(root)+1;
    return !strcmp(name,"custody.keychain") || !strcmp(name,"custody.keychain-db");
}
static bool ui_disabled(void) {
    Boolean enabled=true;
    return TRACE("ui-disable",SecKeychainSetUserInteractionAllowed(false))==errSecSuccess
        && TRACE("ui-check",SecKeychainGetUserInteractionAllowed(&enabled))==errSecSuccess && !enabled;
}
static bool kc_path(SecKeychainRef ref,char path[PATH_MAX]) {
    UInt32 size=PATH_MAX;
    memset(path,0,PATH_MAX);
    return ref && TRACE("metadata-path",SecKeychainGetPath(ref,&size,path))==errSecSuccess
        && size<PATH_MAX && memchr(path,'\0',PATH_MAX)!=NULL;
}
static bool same_keychain(SecKeychainRef a,SecKeychainRef b) {
    char p[PATH_MAX],q[PATH_MAX];
    return kc_path(a,p) && kc_path(b,q) && strcmp(p,q)==0;
}
static bool same_search(CFArrayRef a,CFArrayRef b) {
    if (!a || !b || CFArrayGetCount(a)!=CFArrayGetCount(b)) return false;
    for (CFIndex i=0;i<CFArrayGetCount(a);++i)
        if (!same_keychain((SecKeychainRef)CFArrayGetValueAtIndex(a,i),
                           (SecKeychainRef)CFArrayGetValueAtIndex(b,i))) return false;
    return true;
}
static bool restore_metadata(SecKeychainRef original,CFArrayRef search) {
    CFArrayRef now=NULL;
    SecKeychainRef current=NULL;
    bool pass=false;
    if (!original || !search) return false;
    CHECK(TRACE("search-copy",SecKeychainCopySearchList(&now))==errSecSuccess);
    if (!same_search(search,now)) CHECK(TRACE("search-restore",SecKeychainSetSearchList(search))==errSecSuccess);
    RELEASE(now);
    if (TRACE("default-copy",SecKeychainCopyDefault(&current))!=errSecSuccess || !same_keychain(original,current)) {
        RELEASE(current);
        CHECK(TRACE("default-restore",SecKeychainSetDefault(original))==errSecSuccess);
    }
    RELEASE(current);
    CHECK(TRACE("search-copy",SecKeychainCopySearchList(&now))==errSecSuccess && same_search(search,now));
    CHECK(TRACE("default-copy",SecKeychainCopyDefault(&current))==errSecSuccess && same_keychain(original,current));
    pass=true;
out:
    RELEASE(now); RELEASE(current); return pass;
}
static void attributes(const char *account,SecKeychainAttribute attrs[2]) {
    attrs[0]=(SecKeychainAttribute){kSecServiceItemAttr,(UInt32)(sizeof(service)-1),(void *)service};
    attrs[1]=(SecKeychainAttribute){kSecAccountItemAttr,(UInt32)strlen(account),(void *)account};
}

/* Check only decrypt-ACL structure, never treat exported application paths or
 * an ACL count as attestation. Actual A/B Security.framework calls are a
 * separate test of operating-system enforcement. */
static int acl_shape(SecKeychainItemRef item) {
    SecAccessRef access=NULL; CFArrayRef list=NULL,apps=NULL,any=NULL; CFStringRef name=NULL;
    CSSM_ACL_KEYCHAIN_PROMPT_SELECTOR prompt;
    int result=-1;
    CHECK(TRACE("item-access",SecKeychainItemCopyAccess(item,&access))==errSecSuccess);
    CHECK(TRACE("acl-select",SecAccessCopySelectedACLList(access,CSSM_ACL_AUTHORIZATION_DECRYPT,&list))==errSecSuccess );
    CHECK(TRACE("acl-select",SecAccessCopySelectedACLList(access,CSSM_ACL_AUTHORIZATION_ANY,&any))==errSecSuccess);
    result=0;
    if (!list || CFArrayGetCount(list)!=1 || (any && CFArrayGetCount(any)!=0)) goto out;
    result=-1;
    CHECK(TRACE("acl-read",SecACLCopySimpleContents((SecACLRef)CFArrayGetValueAtIndex(list,0),&apps,&name,&prompt))==errSecSuccess);
    result=apps && CFArrayGetCount(apps)==1 &&
        CFGetTypeID(CFArrayGetValueAtIndex(apps,0))==SecTrustedApplicationGetTypeID();
out:
    RELEASE(name); RELEASE(apps); RELEASE(any); RELEASE(list); RELEASE(access); return result;
}

static bool block(CCOperation mode,const void *key,const unsigned char in[16],unsigned char out[16]) {
    size_t n=0;
    return TRACE("challenge",CCCrypt(mode,kCCAlgorithmAES,kCCOptionECBMode,key,32,NULL,in,16,out,16,&n))==kCCSuccess && n==16;
}
static int denial(OSStatus status) {
    return status==errSecInteractionNotAllowed || status==errSecAuthFailed ? DENIED : FAILED;
}
/* Raw mode exists only in this isolated test so a self-imposed identity guard
 * cannot fake an OS denial. No item data is written to a pipe or output. */
static int reader(const char *mode,const char *root,const char *path,const char *account) {
    SecKeychainRef kc=NULL; SecKeychainSearchRef search=NULL; SecKeychainItemRef item=NULL,extra=NULL;
    void *data=NULL; UInt32 length=0;
    unsigned char cipher[16]={0},plain[16]={0};
    SecKeychainAttribute attrs[2]; SecKeychainAttributeList query={2,attrs};
    int result=FAILED;
    if (!fixture_database(root,path) || strlen(account)>32 || !ui_disabled()) return FAILED;
    CHECK(fread(cipher,1,sizeof(cipher),stdin)==sizeof(cipher) && fgetc(stdin)==EOF);
    CHECK(TRACE("open",SecKeychainOpen(path,&kc))==errSecSuccess && kc);
    attributes(account,attrs);
    OSStatus status=TRACE("item-search",SecKeychainSearchCreateFromAttributes(kc,kSecGenericPasswordItemClass,&query,&search));
    if (status!=errSecSuccess) { if (!strcmp(mode,"locked")) result=denial(status); goto out; }
    status=TRACE("item-next",SecKeychainSearchCopyNext(search,&item));
    if (status==errSecItemNotFound) { result=MISSING; goto out; }
    if (status!=errSecSuccess) { if (!strcmp(mode,"locked")) result=denial(status); goto out; }
    status=TRACE("item-next",SecKeychainSearchCopyNext(search,&extra));
    if (status==errSecSuccess) { result=BAD_ACL; goto out; }
    CHECK(status==errSecItemNotFound);
    if (!strcmp(mode,"guarded")) {
        int shape=acl_shape(item);
        if (shape!=1) { result=shape==0?BAD_ACL:FAILED; goto out; }
    }
    status=TRACE("item-copy",SecKeychainItemCopyContent(item,NULL,NULL,&length,&data));
    if (status!=errSecSuccess) { result=denial(status); goto out; }
    CHECK(data && length==32 && block(kCCDecrypt,data,cipher,plain));
    result=memcmp(plain,phrase,sizeof(phrase))==0?0:FAILED;
out:
    if (data) { if (length==32) wipe(data,32); TRACE("item-free",SecKeychainItemFreeContent(NULL,data)); }
    wipe(plain,sizeof(plain)); RELEASE(extra); RELEASE(item); RELEASE(search); RELEASE(kc);
    return result;
}

static bool run_child(const char *path,const char *root,const char *kc,const char *account,
                      const char *mode,const unsigned char cipher[16],int expected) {
    int pipes[2],status=0; pid_t pid;
    if (pipe(pipes)!=0) return false;
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions)!=0) { close(pipes[0]); close(pipes[1]); return false; }
    char *argv[]={(char *)path,(char *)mode,(char *)root,(char *)kc,(char *)account,NULL};
    int rc=posix_spawn_file_actions_adddup2(&actions,pipes[0],STDIN_FILENO);
    if (!rc) rc=posix_spawn_file_actions_addclose(&actions,pipes[0]);
    if (!rc) rc=posix_spawn_file_actions_addclose(&actions,pipes[1]);
    if (!rc) rc=TRACE("child-spawn",posix_spawn(&pid,path,&actions,NULL,argv,environ));
    posix_spawn_file_actions_destroy(&actions);
    close(pipes[0]);
    if (rc) { close(pipes[1]); return false; }
    ssize_t sent=write(pipes[1],cipher,16);
    close(pipes[1]);
    return TRACE("child-wait",waitpid(pid,&status,0))==pid && sent==16 && WIFEXITED(status) && WEXITSTATUS(status)==expected;
}

enum layout { SINGLE, EXTRA, EMPTY, AMBIGUOUS, NO_DECRYPT };
static bool create_item(SecKeychainRef kc,const char *account,SecTrustedApplicationRef a,
                        SecTrustedApplicationRef b,enum layout kind,const unsigned char key[32]) {
    const void *trusted[]={a,b};
    CFArrayRef apps=NULL,list=NULL; SecACLRef extra=NULL; SecAccessRef access=NULL; SecKeychainItemRef item=NULL;
    SecKeychainAttribute attrs[2]; SecKeychainAttributeList query={2,attrs};
    bool pass=false;
    apps=CFArrayCreate(NULL,trusted,kind==EMPTY?0:kind==EXTRA?2:1,&kCFTypeArrayCallBacks);
    CHECK(apps && TRACE("access-create",SecAccessCreate(CFSTR("Disposable custody fixture"),apps,&access))==errSecSuccess);
    if (kind==AMBIGUOUS || kind==NO_DECRYPT) {
        CHECK(TRACE("acl-select",SecAccessCopySelectedACLList(access,CSSM_ACL_AUTHORIZATION_DECRYPT,&list))==errSecSuccess
              && list && CFArrayGetCount(list)==1);
        if (kind==NO_DECRYPT) {
            CHECK(TRACE("acl-remove",SecACLRemove((SecACLRef)CFArrayGetValueAtIndex(list,0)))==errSecSuccess);
        } else {
            CHECK(TRACE("acl-append",SecACLCreateWithSimpleContents(access,apps,CFSTR("Second fixture ACL"),0,&extra))==errSecSuccess);
            CSSM_ACL_AUTHORIZATION_TAG tag=CSSM_ACL_AUTHORIZATION_DECRYPT;
            CHECK(TRACE("acl-tags",SecACLSetAuthorizations(extra,&tag,1))==errSecSuccess);
        }
    }
    attributes(account,attrs);
    CHECK(TRACE("item-create",SecKeychainItemCreateFromContent(kSecGenericPasswordItemClass,&query,32,key,kc,access,&item))==errSecSuccess);
    CHECK(acl_shape(item)==(kind==SINGLE?1:0));
    pass=true;
out:
    RELEASE(item); RELEASE(extra); RELEASE(list); RELEASE(access); RELEASE(apps); return pass;
}

/* Attempt a real non-interactive revocation of a previously readable item.
 * Permission errors are evidence that this transition is not feasible under
 * the tested policy, never permission to enable UI or weaken the ACL. */
static int revoke_item(SecKeychainRef kc,const char *account) {
    SecKeychainItemRef item=NULL;
    SecAccessRef access=NULL;
    SecKeychainSearchRef search=NULL;
    CFArrayRef list=NULL,empty=NULL;
    SecKeychainAttribute attrs[2]; SecKeychainAttributeList query={2,attrs};
    int result=FAILED;
    attributes(account,attrs);
    CHECK(TRACE("item-search",SecKeychainSearchCreateFromAttributes(kc,kSecGenericPasswordItemClass,&query,&search))==errSecSuccess);
    CHECK(TRACE("item-next",SecKeychainSearchCopyNext(search,&item))==errSecSuccess && acl_shape(item)==1);
    CHECK(TRACE("item-access",SecKeychainItemCopyAccess(item,&access))==errSecSuccess);
    CHECK(TRACE("acl-select",SecAccessCopySelectedACLList(access,CSSM_ACL_AUTHORIZATION_DECRYPT,&list))==errSecSuccess
          && list && CFArrayGetCount(list)==1);
    empty=CFArrayCreate(NULL,NULL,0,&kCFTypeArrayCallBacks);
    CHECK(empty && TRACE("acl-edit",SecACLSetContents((SecACLRef)CFArrayGetValueAtIndex(list,0),empty,
                                           CFSTR("Revoked disposable fixture"),0))==errSecSuccess);
    OSStatus status=TRACE("acl-set",SecKeychainItemSetAccess(item,access));
    if (status!=errSecSuccess) { result=denial(status); goto out; }
    result=acl_shape(item)==0?0:FAILED;
out:
    RELEASE(empty); RELEASE(list); RELEASE(access); RELEASE(item); RELEASE(search); return result;
}

static bool child_path(char path[PATH_MAX],const char *root,const char *name) {
    int n=snprintf(path,PATH_MAX,"%s/%s",root,name);
    return n>0 && n<PATH_MAX;
}
static int driver(const char *root) {
    char a[PATH_MAX],b[PATH_MAX],c[PATH_MAX],saved[PATH_MAX],staged[PATH_MAX],kcname[PATH_MAX],kcpath[PATH_MAX],kcdb[PATH_MAX];
    SecKeychainRef original=NULL,kc=NULL; CFArrayRef search=NULL;
    SecTrustedApplicationRef ta=NULL,tb=NULL;
    unsigned char rnd[32]={0},first[32]={0},second[32]={0},c1[16]={0},c2[16]={0};
    char password[65]={0}; static const char hex[]="0123456789abcdef";
    bool metadata=false,pass=false,swapped=false,saved_a=false;
    struct stat st;
    CHECK(ui_disabled() && child_path(a,root,"A") && child_path(b,root,"B")
          && child_path(c,root,"C") && child_path(saved,root,"A.saved") && child_path(staged,root,"B.stage")
          && child_path(kcname,root,"custody.keychain") && child_path(kcdb,root,"custody.keychain-db"));
    CHECK(private_file(root,a) && private_file(root,b) && private_file(root,c) && private_file(root,staged));
    CHECK(lstat(kcname,&st)!=0 && errno==ENOENT && lstat(kcdb,&st)!=0 && errno==ENOENT && TRACE("default-copy",SecKeychainCopyDefault(&original))==errSecSuccess
          && original && TRACE("search-copy",SecKeychainCopySearchList(&search))==errSecSuccess && search);
    metadata=true;
    step="create";
    CHECK(TRACE("random",SecRandomCopyBytes(kSecRandomDefault,sizeof(rnd),rnd))==errSecSuccess);
    CHECK(TRACE("random",SecRandomCopyBytes(kSecRandomDefault,sizeof(first),first))==errSecSuccess);
    CHECK(TRACE("random",SecRandomCopyBytes(kSecRandomDefault,sizeof(second),second))==errSecSuccess && memcmp(first,second,32));
    for (size_t i=0;i<sizeof(rnd);++i) { password[2*i]=hex[rnd[i]>>4]; password[2*i+1]=hex[rnd[i]&15]; }
    CHECK(TRACE("create",SecKeychainCreate(kcname,64,password,false,NULL,&kc))==errSecSuccess && kc);
    CHECK(kc_path(kc,kcpath) && fixture_database(root,kcpath) && restore_metadata(original,search));
    CHECK(TRACE("trusted-app",SecTrustedApplicationCreateFromPath(a,&ta))==errSecSuccess &&
          TRACE("trusted-app",SecTrustedApplicationCreateFromPath(b,&tb))==errSecSuccess);
    step="enroll";
    CHECK(create_item(kc,"epoch-001",ta,tb,SINGLE,first) && block(kCCEncrypt,first,phrase,c1));
    step="allowed-A";
    CHECK(run_child(a,root,kcpath,"epoch-001","guarded",c1,0));
    step="same-id-B";
    CHECK(run_child(b,root,kcpath,"epoch-001","raw",c1,DENIED));
    step="other-id-C";
    CHECK(run_child(c,root,kcpath,"epoch-001","raw",c1,DENIED));
    /* Replace the path, not the mapped executable bytes. The second executable
     * is a separately signed fixture with a different designated requirement. */
    step="same-path";
    CHECK(rename(a,saved)==0); saved_a=true;
    CHECK(rename(staged,a)==0); swapped=true;
    CHECK(run_child(a,root,kcpath,"epoch-001","raw",c1,DENIED));
    CHECK(rename(a,staged)==0); swapped=false;
    CHECK(rename(saved,a)==0); saved_a=false;
    CHECK(run_child(a,root,kcpath,"epoch-001","guarded",c1,0));
    step="acl-shape";
    CHECK(create_item(kc,"extra",ta,tb,EXTRA,first) && run_child(a,root,kcpath,"extra","guarded",c1,BAD_ACL));
    CHECK(create_item(kc,"empty",ta,tb,EMPTY,first) && run_child(a,root,kcpath,"empty","guarded",c1,BAD_ACL));
    CHECK(run_child(a,root,kcpath,"empty","raw",c1,DENIED));
    CHECK(create_item(kc,"ambiguous",ta,tb,AMBIGUOUS,first) && run_child(a,root,kcpath,"ambiguous","guarded",c1,BAD_ACL));
    CHECK(create_item(kc,"no-decrypt",ta,tb,NO_DECRYPT,first) && run_child(a,root,kcpath,"no-decrypt","guarded",c1,BAD_ACL));
    CHECK(run_child(a,root,kcpath,"not-enrolled","raw",c1,MISSING));
    step="rotation";
    CHECK(create_item(kc,"epoch-002",ta,tb,SINGLE,second) && block(kCCEncrypt,second,phrase,c2));
    CHECK(create_item(kc,"revoke-target",ta,tb,SINGLE,first));
    wipe(first,sizeof(first)); wipe(second,sizeof(second));
    CHECK(run_child(a,root,kcpath,"epoch-002","guarded",c2,0));
    CHECK(run_child(a,root,kcpath,"epoch-001","guarded",c1,0));
    step="lock";
    CHECK(TRACE("lock",SecKeychainLock(kc))==errSecSuccess);
    SecKeychainStatus status=0;
    CHECK(TRACE("lock-status",SecKeychainGetStatus(kc,&status))==errSecSuccess && !(status&kSecUnlockStateStatus));
    CHECK(run_child(a,root,kcpath,"epoch-001","locked",c1,DENIED));
    CHECK(TRACE("unlock",SecKeychainUnlock(kc,64,password,true))==errSecSuccess);
    CHECK(run_child(a,root,kcpath,"epoch-001","guarded",c1,0) && run_child(a,root,kcpath,"epoch-002","guarded",c2,0));
    step="revoke";
    CHECK(run_child(a,root,kcpath,"revoke-target","guarded",c1,0));
    int revoked=revoke_item(kc,"revoke-target");
    if (revoked==DENIED) { step="revoke-unsupported"; goto out; }
    CHECK(revoked==0);
    CHECK(run_child(a,root,kcpath,"revoke-target","guarded",c1,BAD_ACL));
    CHECK(run_child(a,root,kcpath,"revoke-target","raw",c1,DENIED));
    pass=true;
out:
    if (swapped && rename(a,staged)!=0) pass=false;
    if (saved_a && rename(saved,a)!=0) pass=false;
    if (kc) {
        if (!kc_path(kc,kcpath) || !fixture_database(root,kcpath) || TRACE("delete",SecKeychainDelete(kc))!=errSecSuccess) pass=false;
        else if (lstat(kcpath,&st)==0 || errno!=ENOENT) pass=false;
    }
    if (metadata && !TRACE("final-restore",restore_metadata(original,search))) { step="restore"; pass=false; }
    RELEASE(ta); RELEASE(tb); RELEASE(kc); RELEASE(search); RELEASE(original);
    wipe(rnd,sizeof(rnd)); wipe(first,sizeof(first)); wipe(second,sizeof(second));
    wipe(password,sizeof(password));
    if (!pass) { fprintf(stderr,"HOSTED_ACL_HOLD: %s\n",step); return FAILED; }
    puts("HOSTED_ACL_PASS: OS A/B/C identity and path replacement, ACL rejection, rotation, lock, revoke and metadata restored");
    return 0;
}
int main(int argc,char **argv) {
    if (argc<3 || !private_root(argv[2])) return FAILED;
    signal(SIGPIPE,SIG_IGN);
    if (argc==3 && !strcmp(argv[1],"driver") && fixture_variant==1) {
        if (!report_session()) return FAILED;
        return driver(argv[2]);
    }
    if (argc==5 && (!strcmp(argv[1],"raw") || !strcmp(argv[1],"guarded") || !strcmp(argv[1],"locked"))) {
        role="reader";
        if (!report_session()) return FAILED;
        return reader(argv[1],argv[2],argv[3],argv[4]);
    }
    return FAILED;
}
