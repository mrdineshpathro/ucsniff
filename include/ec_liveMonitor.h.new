#ifndef INCLUDE_LIVEMONITOR
#define INCLUDE_LIVEMONITOR

#define MONITOR_DONOTHING 0
#define MONITOR_START 1
#define MONITOR_STOP 2
#define NUM_MONITOR_CALLS 2 
#define SIPCALL 1
#define SKINNYCALL 2
#define FWDVIDEOPORT "1234"
#define REVVIDEOPORT "2010"
#define FWDVIDEOPORTSKINNY "1236"
#define REVVIDEOPORTSKINNY "2012"
#define FWDVIDEOPORT_INT 1234
#define REVVIDEOPORT_INT 2010
#define FWDVIDEOPORT_INT_SKINNY 1236
#define REVVIDEOPORT_INT_SKINNY 2012
#define FWDVIDEOFT 0
#define REVVIDEOFT 1
#define FWDAUDIOFT 2
#define REVAUDIOFT 3

#include <targets.h>

/* File pointer for monitoring the live video */
int liveMonitorHandler(rtpSIP*, int, char, struct sniff_rtp*);
int liveMonitorHandlerSkinny(struct rtp_data*, int, char, struct sniff_rtp*);
void stopCurrentlyMonitoringStream();
void stopMonitoringCall(void*, int);

#ifdef HAVE_LIB_VLC

void sendRTP(u_char *, int, int, int);
void deleteIDRPicture(struct idrPicture *);
void startLiveMonitorPlayer(int fileType,int *);
void startLiveMonitorPlayerSkinny(int fileType,int *);
void stopCurrentlyMonitoringStream();
int createSDPFile(int fileType, char *rtpmap, char *fmtp, char *payloadType);
int createSDPFileSkinny(int fileType, char *payloadType);
void closeLibVlc();

#endif

#endif
