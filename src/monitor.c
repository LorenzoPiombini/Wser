#include <stdio.h>  
#include <errno.h>
#include <unistd.h>
#include <string.h>
#include "monitor.h"
#if defined(__linux__)
	#include <sys/epoll.h>
#elif defined(__APPLE__)
	#include <sys/types.h>
	#include <sys/event.h>
	#include <sys/socket.h>
	#include <netinet/in.h>
	#include <fcntl.h>
#endif

static char prog[] = "wser"; 


#if defined(__linux__)
	struct epoll_event ev;
	struct epoll_event events[MAX_EVENTS];
	int epollfd = -1;
#elif defined(__APPLE__) 
	int kqfd = -1;
	struct kevent events[MAX_EVENTS];
	static pid_t k_owner = -1;
	static void close_old_kqueue(void);
	static int set_filter(int sock, int16_t filter, int on);
#endif

int nfds = -1;


#define MAX_SK_LIST 256
static int sock_list[MAX_SK_LIST];
static int look_for_free_index();
static int find_sock(int sock);
static int free_socket_list(int sock);


int start_monitor(int sock)
{
	int newfd = -1;
#if defined(__linux__)
	newfd = epoll_create1(EPOLL_CLOEXEC);
#elif defined(__APPLE__)
	newfd = kqueue();
#endif

	if (newfd == -1){
		fprintf(stderr,"(%s): failed to initialize monitor, %s:%d.\n",prog,__FILE__,__LINE__);
		return -1;
	}
#if defined(__APPLE__)
	if (fcntl(newfd, F_SETFD, FD_CLOEXEC) == -1) {
		close(newfd);
		fprintf(stderr,"(%s): cannot set FD_CLOEXEC, %s:%d.\n",prog,__FILE__,__LINE__);
		return -1;
	}
	
	close_old_kqueue();
	kqfd = newfd;
	k_owner = getpid();
#elif defined(__linux__)
    if(epollfd >= 0) close(epollfd);
    epollfd = newfd;
#endif

    memset(sock_list, -1, sizeof(sock_list));
#if defined(__linux__)
    if(add_socket_to_monitor(sock, EPOLLIN) == -1){
        int error = errno;
        stop_monitor();
        errno = error;
        return -1;
    }
#elif defined(__APPLE__) 
	printf("kqfd is %d\n",kqfd);
    if(add_socket_to_monitor(sock, EVFILT_READ) == -1){
        int error = errno;
        stop_monitor();
        errno = error;
		printf("error is %s\n",strerror(errno));
        return -1;
    }
#endif 
	return 0;
}

int monitor_events(int timer)
{
#if defined(__APPLE__)
	struct timespec ts, *timeout = NULL;
	if (timer >= 0) {
		ts.tv_sec = timer / 1000;
		ts.tv_nsec = (timer % 1000) * 1000000L;
		timeout = &ts;
	}
	
	nfds = kevent(kqfd, NULL, 0, events, MAX_EVENTS, timeout);
#elif defined(__linux__)

	errno = 0;
	nfds = epoll_wait(epollfd, events, MAX_EVENTS, timer);
#endif

	if(nfds == -1){
		if(errno == EINTR) return MONITOR_INTERRUPTED;
#if defined(__linux__)
		fprintf(stderr,"(%s): epoll_wait() failed %s:%d.\n",prog,__FILE__,__LINE__);
#elif defined(__APPLE__)
		fprintf(stderr,"(%s): kevent() failed %s:%d.\n",prog,__FILE__,__LINE__);
#endif
		return -1;
	}

	if(nfds == 0){
		fprintf(stderr,"(%s): timer expired! %s:%d.\n",prog,__FILE__,__LINE__);
		return -1;
	}
	return nfds;
}

int add_socket_to_monitor(int sock,int event)
{
	
#if defined(__linux__)
	if(sock < 0 || epollfd < 0) { 
		errno = EBADF; 
		return -1;
	 }
#elif defined(__APPLE__)
	if(sock < 0 || kqfd < 0){ 
		errno = EBADF;
		printf("i am at line %d",__LINE__);
		return -1;
	}
#endif
    if(find_sock(sock) == 0) return modify_monitor_event(sock, event);

	int index = -1;
	if(find_sock(sock) == -1){
		index = look_for_free_index();

		if(index == -1) return -1; /* think about this line */

		sock_list[index] = sock;
	}
	errno = 0;
#if defined(__linux__)		
	ev.events = event;
	ev.data.fd = sock;
	if (epoll_ctl(epollfd, EPOLL_CTL_ADD, sock, &ev) == -1) {
		if(errno == EEXIST) {
			if(index != -1)
				sock_list[index] = -1;
			return errno;
		}

		if(index != -1)
			sock_list[index] = -1;

        	fprintf(stderr,"(%s): cannot add socket to monitor",prog);
		return -1;
	}
#elif defined(__APPLE__)
	struct kevent ch;
	//this set the structure kevent
	EV_SET(&ch,sock, event, EV_ADD,0,0,NULL);

	if (kevent(kqfd, &ch, 1, NULL, 0, NULL) == -1) {
		EV_SET(&ch, sock, event, EV_DELETE, 0, 0, NULL);
		kevent(kqfd, &ch, 1, NULL, 0, NULL);
		
		sock_list[index] = -1;
		fprintf(stderr,"(%s): cannot add socket to monitor, error is %d (%s)\n",prog,errno,strerror(errno));
		return -1;
	}
#endif
	return 0;
}

#if defined(__APPLE__)
static void close_old_kqueue(void)
{
	if (kqfd >= 0 && k_owner == getpid()) close(kqfd);
	kqfd = -1;
	k_owner = -1;
}

static int set_filter(int sock, int16_t filter, int on)
{
	struct kevent ch;
	EV_SET(&ch, sock, filter, on ? EV_ADD : EV_DELETE, 0, 0, NULL);
	if (kevent(kqfd, &ch, 1, NULL, 0, NULL) == -1) {
		if (!on && errno == ENOENT) return 0;
		return -1;
	}
	return 0;
}
#endif

int remove_socket_from_monitor(int sock)
{
	errno = 0;
#if defined(__APPLE__)
	if (set_filter(sock, EVFILT_READ, 0) == -1) {
		fprintf(stderr,"(%s): cannot remove socket from monitor: %s\n",prog,strerror(errno));
		return -1;
	}
	if (set_filter(sock, EVFILT_WRITE, 0) == -1) {
		fprintf(stderr,"(%s): cannot remove socket from monitor: %s\n",prog,strerror(errno));
		return -1;
	}
#elif defined(__linux__)	
	if (epoll_ctl(epollfd, EPOLL_CTL_DEL, sock,NULL) == -1) {
               fprintf(stderr,"(%s): cannot remove socket from monitor: %s\n",prog,strerror(errno));
	       if (free_socket_list(sock) == -1) {
		       fprintf(stderr,"(%s):socket %d not found in list.\n",prog,sock);
		       return -1;
	       }
		   return -1;
	}
#endif

	if (free_socket_list(sock) == -1) {
		fprintf(stderr,"(%s):socket %d not found in list.\n",prog,sock);
		return -1;
	}

	return 0;
}

int modify_monitor_event(int sock, int event)
{
#if defined(__APPLE__)
	if (find_sock(sock) == -1) {
		return -1;
	}
	if (set_filter(sock, EVFILT_READ, event == EVFILT_READ) == -1
			|| set_filter(sock, EVFILT_WRITE, event == EVFILT_WRITE) == -1) {
		fprintf(stderr,"(%s): cannot modify socket event in the monitor",prog);
		return -1;
	}
#elif defined(__linux__)
	ev.events = event;
	ev.data.fd = sock;
	if (epoll_ctl(epollfd, EPOLL_CTL_MOD, sock, &ev) == -1) {
		fprintf(stderr,"(%s): cannot modify socket event in the monitor",prog);
		return -1;
	}
#endif
	return 0;
}

void stop_monitor()
{
#if defined(__linux__)
    if(epollfd >= 0) close(epollfd);
    epollfd = -1;
#elif defined(__APPLE__)
    if(kqfd >= 0) close(kqfd);
    kqfd = -1;
#endif
    memset(sock_list, -1, sizeof(sock_list));
}

int is_sock_in_monitor(int sock){
	for(int i = 0; i < MAX_SK_LIST; i++)
		if(sock_list[i] == sock) return 1;

	return 0;
}
static int look_for_free_index()
{
	for(int i = 0; i < MAX_SK_LIST; i++)
		if(sock_list[i] == -1) return i;

	return -1;
}

static int free_socket_list(int sock)
{
	for(int i = 0; i < MAX_SK_LIST; i++){
		if (sock_list[i] == sock) {
			sock_list[i] = -1;
			return 0;
		}
	}
	return -1;
}

static int find_sock(int sock){
	int i;
	for(i = 0; i < MAX_SK_LIST; i++)
		if(sock_list[i] == sock) return 0;

	return -1;
}
