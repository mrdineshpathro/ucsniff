
#ifndef EC_VOIPLOGFILES_H
#define EC_VOIPLOGFILES_H

#include <ec.h>
#include <pcap.h>
//#include <stdio.h>
//#include <stdlib.h>

/* output call log file */
FILE *ofile;
char *file_name;

/* output call detail log file */
FILE *odetailfile;
char *detail_file_name;

/* output sccp messages log */
FILE *sccpfile;
char *skinny_fname;

/* phone targets file */
FILE *ftargets;
char *targetsfile;

/* output sip messages log */
FILE *sipfile;
char *sip_fname;
FILE *siprtpfile;
char *siprtp_fname;

/* SIP message pcap dumping */
pcap_t *sipdp;
pcap_dumper_t *sipdumper;
char *sipPcapDump;

void initVoipLogFiles();	/* Initializes the log file names */
void openVoipLogFiles();	/* Opens the log files */
void closeVoipLogFiles();	/* Closes the log files */

#endif
