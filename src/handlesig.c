#if defined(__linux__)
	#include <sys/prctl.h>
	#include <sys/signalfd.h>
#elif defined(__APPLE__)
	#include <time.h>
	#include <pthread.h>
	#include <fcntl.h>
	#include <stdint.h>
	#include <sys/types.h>
	#include <sys/event.h>
	#include <sys/time.h>
#endif

#include <signal.h>
#include <unistd.h>
#include <errno.h>
#include <sys/wait.h>
#include "handlesig.h"


pid_t db_proc = -1;
pid_t ssl_proc = -1;
pid_t http_proc = -1;
static pid_t server_parent = -1;
static int reload_fd = -1;

static int configure_sighup(int reload_enabled);
#if defined(__APPLE__)
static void *parent_watcher(void *arg);
static int die_with_parent(pid_t parent);
static int new_kqueue(void);


static int new_kqueue(void)
{
	int kq = kqueue();
	if (kq == -1) return -1;

	if (fcntl(kq,F_SETFD, FD_CLOEXEC) == -1) {
		close(kq);
		return -1;
	}
	return kq;
}
#endif


static int configure_sighup(int reload_enabled)
{
	sigset_t mask;
	struct sigaction act = {0};

	if(reload_fd >= 0){
		close(reload_fd);
		reload_fd = -1;
	}

#if defined(__APPLE__)	
	act.sa_handler = SIG_IGN;
	sigemptyset(&act.sa_mask);
	if (sigaction(SIGHUP, &act, NULL) == -1) return -1;
#endif

	sigemptyset(&mask);
	sigaddset(&mask, SIGHUP);

#if defined(__APPLE__)
	if (sigprocmask(SIG_UNBLOCK, &mask, NULL) == -1) return -1;
	if (!reload_enabled) return 0;
	int kq = new_kqueue();
	if (kq == -1) return -1;

	struct kevent ch;
	EV_SET(&ch, SIGHUP, EVFILT_SIGNAL, EV_ADD | EV_CLEAR, 0, 0, NULL);
	if (kevent(kq, &ch, 1, NULL, 0, NULL) == -1) {
		close(kq);
		return -1;
	} 

	reload_fd = kq;
	return 0;
#endif

#if defined(__linux__)
	if (reload_enabled) {
		act.sa_handler = SIG_DFL;
		sigemptyset(&act.sa_mask);
		
		if(sigaction(SIGHUP, &act, NULL) == -1) return -1;

		if (sigprocmask(SIG_BLOCK, &mask, NULL) == -1) return -1;

		reload_fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
 
		return reload_fd == -1 ? -1 : 0;
	}

	act.sa_handler = SIG_IGN;
	sigemptyset(&act.sa_mask);

	if (sigaction(SIGHUP, &act, NULL) == -1) return -1;
	
	return sigprocmask(SIG_UNBLOCK, &mask, NULL);
#endif
}

int certificate_reload_fd(void)
{
	return reload_fd;
}

int consume_certificate_reload(void)
{
#if defined(__APPLE__)
	const struct timespec no_wait = {0,0};
	struct kevent ev;
#elif defined(__linux__)
	struct signalfd_siginfo info;
#endif
	int received = 0;

	for (;;) {

#if defined(__APPLE__)
		int n = kevent(reload_fd, NULL, 0, &ev, 1, &no_wait);
		if (n == 1) {
			if (ev.filter == EVFILT_SIGNAL && ev.ident == SIGHUP) received = 1;
			continue;
		}
		if ( n == 0) return received;
		if (errno == EINTR) continue;
#elif defined(__linux__)
		ssize_t n = read(reload_fd, &info, sizeof(info));
		if (n == (ssize_t)sizeof(info)) {
			if(info.ssi_signo == SIGHUP){
				received = 1;
			}
			continue;
		}
		if (n == -1 && errno == EINTR) continue;
		if (n == -1 
			&& (errno == EAGAIN || errno == EWOULDBLOCK)) return received;
#endif
		return -1;
	}
}

static void terminate_process(int signo)
{
    /* No stdio, allocator, OpenSSL, epoll bookkeeping, or stale PID lists here.
     * The kernel closes descriptors and terminates our attached children. */
    _exit(128 + signo);
}


static int install_handlers(int reload_enabled)
{
    struct sigaction act = {0};
    sigemptyset(&act.sa_mask);
    sigaddset(&act.sa_mask, SIGINT);
    sigaddset(&act.sa_mask, SIGTERM);

    act.sa_handler = terminate_process;
    if(sigaction(SIGINT, &act, NULL) || sigaction(SIGTERM, &act, NULL)) return -1;

    /* A disconnected peer is an I/O failure, not a server shutdown request. */
    act.sa_handler = SIG_IGN;
    if(sigaction(SIGPIPE, &act, NULL)) return -1;

	if(configure_sighup(reload_enabled) == -1) return -1;

    /* 
		man pages (man 2 sigaction) says that:
				POSIX.1-1990  disallowed  setting the action for SIGCHLD to SIG_IGN.  
				POSIX.1-2001 and later allow this possibility, so that ignoring SIGCHLD can be used to prevent the creation of zombies (see wait(2)).
			  	Nevertheless, the historical BSD and System V behaviors for ignoring SIGCHLD differ, so that
       			the only completely portable method of ensuring that terminated children do not become zombies 
				is to catch the SIGCHLD signal and perform a  wait(2) or similar.

		this make the children waitable;
	*/
    act.sa_handler = SIG_DFL;
    act.sa_flags = SA_NOCLDWAIT;
    if(sigaction(SIGCHLD, &act, NULL)) return -1;
    return 0;
}

int handle_sig_main_process(void) { return install_handlers(1); }
int handle_sig_http_process(void) { return install_handlers(0); }
int handle_sig_ssl_process(void) { return install_handlers(1); }
int handle_sig_db_process(void) { return install_handlers(0); }

#if defined(__APPLE__)
static void *parent_watcher(void *arg)
{
	int kq = (int)(intptr_t)arg;
	struct kevent ev;
	int n;

	do {
		n = kevent(kq, NULL, 0, &ev, 1 ,NULL);
	} while (n == 0 || (n == -1 && errno == EINTR));
	
	kill(getpid(), SIGKILL);
	_exit(125);
}

static int die_with_parent(pid_t parent)
{
	int kq = new_kqueue();
	if (kq == -1) return -1;

	struct kevent ch;
	EV_SET(&ch, parent, EVFILT_PROC, EV_ADD, NOTE_EXIT, 0, NULL);
	if (kevent(kq, &ch, 1, NULL, 0, NULL) == -1) return -1;

	sigset_t all, old;
	sigfillset(&all);
	int e = pthread_sigmask(SIG_SETMASK, &all, &old);
	if (e != 0) {
		return -1;
	}

	pthread_t thread;
	e = pthread_create(&thread, NULL, parent_watcher, (void*)(intptr_t)kq);
	if ( e == 0) pthread_detach(thread);

	int restore = pthread_sigmask(SIG_SETMASK, &old, NULL);
	if (e == 0) e = restore;
	if (e != 0) return -1;

	return 0;
}
#endif

pid_t server_fork(void)
{
    pid_t parent = getpid();
    pid_t child = fork();
    if(child == 0){
        server_parent = parent;

#if defined(__linux__)
        /* Linux clears this setting at every fork: arm it in EVERY child.
         * SIGKILL also covers a blocked worker or a parent killed with -9. */
        if (prctl(PR_SET_PDEATHSIG, (long)SIGKILL, 0L, 0L, 0L) == -1)
            _exit(125);
#elif defined(__APPLE__)
		reload_fd = -1;
		if (die_with_parent(parent) == -1) _exit(125);
#endif
        /* Parent may have exited between fork and prctl. Never attach to init. */

        if(getppid() != parent) _exit(125);
		
    }
    return child;
}

int signal_server_process(pid_t pid, int signo)
{
    /* Reject init, process groups, and the broadcast sentinel, even on error paths. */
    if(pid <= 1){ errno = EINVAL; return -1; }
    return kill(pid, signo);
}

int signal_server_parent(int signo)
{
    if(server_parent <= 1 || getppid() != server_parent){ errno = ESRCH; return -1; }
    return signal_server_process(server_parent, signo);
}

int server_child_running(pid_t pid)
{
    if(pid <= 1) return 0;
    int status;
    pid_t result;
    do { 
		result = waitpid(pid, &status, WNOHANG); 
	} while(result < 0 && errno == EINTR);

    return result == 0;
}

