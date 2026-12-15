#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

/* Research-only helper. Use synthetic targets created by campaign.py. */
static void die(const char *s) { perror(s); exit(2); }
static unsigned long num(const char *s) {
    char *end; errno=0; unsigned long v=strtoul(s,&end,10);
    if(errno || !*s || *end || *s=='-') {fputs("invalid number\n",stderr);exit(2);} return v;
}
static void add(char **v,size_t *at,unsigned long len,unsigned long count) {
    if(len>200000 || count>800000 || *at+count>800000) {fputs("probe bounds\n",stderr);exit(2);}
    char *s=malloc(len+1); if(!s) die("malloc"); memset(s,'x',len); s[len]=0;
    for(unsigned long i=0;i<count;i++) v[(*at)++]=s;
}
int main(int argc,char **argv) {
    if(argc<5 || (argc-5)%3) return 2;
    unsigned long stack=num(argv[1]); const char *path=argv[2];
    char **av=calloc(800001,sizeof *av), **ev=calloc(800001,sizeof *ev);
    if(!av||!ev) die("calloc");
    size_t ac=0,ec=0;
    if(strcmp(argv[3],"none")) add(av,&ac,num(argv[3]),1);
    if(strcmp(argv[4],"--")) return 2;
    for(int i=5;i<argc;i+=3) {
        unsigned long l=num(argv[i+1]),n=num(argv[i+2]);
        if(!strcmp(argv[i],"a")) add(av,&ac,l,n);
        else if(!strcmp(argv[i],"e")) add(ev,&ec,l,n);
        else return 2;
    }
    int p[2]; if(pipe2(p,O_CLOEXEC)) die("pipe2"); pid_t child=fork(); if(child<0) die("fork");
    if(child==0) {
        close(p[0]); struct rlimit r={stack,stack}; int e;
        if(setrlimit(RLIMIT_STACK,&r)) {e=-errno;} else {execve(path,av,ev);e=errno;}
        ssize_t n=write(p[1],&e,sizeof e); (void)n; _exit(111);
    }
    close(p[1]); int e=0; ssize_t n; do {n=read(p[0],&e,sizeof e);} while(n<0&&errno==EINTR);
    close(p[0]); int status; while(waitpid(child,&status,0)<0) {if(errno!=EINTR) die("waitpid");}
    if(n!=0&&n!=sizeof e) return 2;
    printf("{\"errno\":%d,\"exit\":%d,\"signal\":%d}\n",e,WIFEXITED(status)?WEXITSTATUS(status):-1,WIFSIGNALED(status)?WTERMSIG(status):0);
    return 0;
}
