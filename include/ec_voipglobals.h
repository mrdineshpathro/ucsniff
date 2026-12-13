
#ifndef EC_VOIPGLOBALS_H
#define EC_VOIPGLOBALS_H

int ucsniffInstantCtr;	/* Number of instants ucsniff gui is started */
int aceSuccess;			/* Set to 1 if corporate download is successful*/
int mitmSuccess;		/* Set to 1 if mitm is successful */
int guiShutdown;		/* Set to 1 if JUCE gui has be shutdown */
char *macString;		/* Holds the mac authentication token for downloading the corporate directory */
int ifaceType;			/* Returns the index of the interface selected from comboBox */
int numHosts;			/* Number of hosts in the subnet */
int learning_yes;		/* Set to 1 if running in learning mode */
int garpb_yes;			/* Set to 1 if unicast arp request poisoning is enabled */
int guimode;			/* Set to 1 for guimode */
int textmode;			/* Set to 1 by default */
int vlan_id;			/* Holds the vlan id specified with -v option */
char *IfName_temp;		/* Interface pointer */
int IfName_temp_len;		/* Length of the interface */
int cdp_mode_type;		/* 1 = cdp spoof mode and 0 = cdp sniff m0de */
int cdp_mode_yes;		/* If cdp mode is enabled */
int vlan_yes;			/* If vlan id is specified directly */
int garpdb_yes;			/* Set to 1 if GARP Bypass disablement attack is enabled */
int tftp_modify_yes;		/* Set to 1 if TFTP Modify attack is enabled, enables garp in the configuration */
int mixAv_modify_yes;
int intfd;			/* Set to 1 if interface is specified */
int tftp_yes;			/* Set to 1 if the IP address of the TFTP server is entered */
int mac_yes;			/* Set to 1 if the mac address is entered for downloading the corporate directory */
char mac_name[64];		/* Holds the mac address */
int ace_yes;			/* Set to 1 if corporate download is enabled */
int target_yes;			/* Running in target mode */
int monitor_yes;		/* Running in monitor mode */
int voipdebug;			/* Voip debug is enabled, logs the sip debug messages to sip.log */
int fromExtension;		/* Set to 1 if the from-uri is specified for monitoring calls only from that specific uri */
char fromExtensionMonitor[64];	/* The from-uri */

#endif
