/* A audio player header. Sends the decoded audio to /dev/dsp */

#define AUDIODEVICE		"/dev/dsp"	/* Default audio device */
#define AUDIOIPC_LOCK	0x33333333	/* Default IPC key for audio semaphores */

int initDSP(int, int, int); /* This functions locks the audio semaphore and opens/initializes the device for playing */
int killDSP(); /* This functions closes the audio device and free the audio semaphore */
int playDSP(short *, int, int); /* Sends the of data of specified length to the audio device for playing */ 
