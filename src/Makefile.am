
# $Id: Makefile.am,v 1.84 2004/11/05 10:01:14 alor Exp $

AUTOMAKE_OPTIONS = subdir-objects

include $(top_srcdir)/Makefile.am.common

SUBDIRS = os interfaces

bin_PROGRAMS = ucsniff

EXTRA_DIST = ettercap.rc

ucsniff_SOURCES = arp.c \
		   monitor.c \
		   wav.c \
		   g722_decode.c \
		   au.c \
		   auto.c \
		   btrworth.c \
		   g711.c \
		   handlers.c \
		   misc.c \
		   sox.c \
		   raw.c \
		   stio.c \
		   trim.c \
		   util.c \
		   buildmsg.c \
		   targets.c \
		   cache.c \
		   client.c \
		   vutils.c \
		   dhcpconfig.c \
		   directory_parser.c \
		   http_handler.c \
		   http_packet.c \
		   peekfd.c \
		   signals.c \
		   tftp_client.c \
		   udpipgen.c \
		   vc_voiphop.c \
		   xml_config_parser.c \
		   vc_stristr.c \
		   vc_capture.c \
                   vc_checksum.c \
                   vc_conf.c \
                   vc_connbuf.c \
                   vc_conntrack.c \
                   vc_debug.c \
                   vc_decode.c \
                   vc_dispatcher.c \
                   vc_dissect.c \
                   vc_error.c \
                   vc_file.c \
                   vc_filter.c \
                   vc_fingerprint.c \
                   vc_format.c \
                   vc_globals.c \
                   vc_hash.c \
                   vc_hook.c \
                   vc_inet.c \
                   vc_inject.c \
                   vc_interfaces.c \
                   vc_log.c \
                   vc_main.c \
                   vc_manuf.c \
                   vc_mitm.c \
                   vc_packet.c \
                   vc_parser.c \
                   vc_passive.c \
                   vc_plugins.c \
                   vc_poll.c \
                   vc_profiles.c \
                   vc_resolv.c \
                   vc_scan.c \
                   vc_send.c \
                   vc_services.c \
                   vc_session.c \
                   vc_signals.c \
                   vc_socket.c \
                   vc_sniff.c \
                   vc_sniff_bridge.c \
                   vc_sniff_unified.c \
                   vc_sslwrap.c \
                   vc_stats.c \
                   vc_streambuf.c \
                   vc_strings.c \
                   vc_threads.c \
                   vc_ui.c \
					vc_garpb.c \
					vc_tftpmodify.c \
					vc_voiplogfiles.c \
					vc_update.c \
					codecs/isac/arith_routines.c \
					codecs/isac/arith_routines_hist.c \
					codecs/isac/arith_routines_logist.c \
					codecs/isac/bandwidth_estimator.c \
					codecs/isac/crc.c \
					codecs/isac/decode_bwe.c \
					codecs/isac/decode.c \
					codecs/isac/encode.c \
					codecs/isac/encode_lpc_swb.c \
					codecs/isac/entropy_coding.c \
					codecs/isac/fft.c \
					codecs/isac/filterbanks.c \
					codecs/isac/filterbank_tables.c \
					codecs/isac/filter_functions.c \
					codecs/isac/intialize.c \
					codecs/isac/isac.c \
					codecs/isac/lattice.c \
					codecs/isac/lpc_analysis.c \
					codecs/isac/lpc_gain_swb_tables.c \
					codecs/isac/lpc_shape_swb12_tables.c \
					codecs/isac/lpc_shape_swb16_tables.c \
					codecs/isac/lpc_tables.c \
					codecs/isac/pitch_estimator.c \
					codecs/isac/pitch_filter.c \
					codecs/isac/pitch_gain_tables.c \
					codecs/isac/pitch_lag_tables.c \
					codecs/isac/spectrum_ar_model_tables.c \
					codecs/isac/transform.c \
					codecs/isac/division_operations.c \
					codecs/isac/splitting_filter.c \
					codecs/isac/refl_coef_to_lpc.c \
					codecs/isac/auto_corr_to_refl_coef.c
                   

if ARCH_X32

ucsniff_SOURCES += g729_decoder.cpp \
				   g723_decoder.cpp \
				   g726_decoder.c
endif				   

if HAVE_JUCE_GUI
	
ucsniff_SOURCES += queue.c \
                   juceUCSniffFunc.c \
                   juce_LibrarySource.cpp \
                   MainComponent.cpp \
                   ToolbarWorker.cpp \
                   ImageData.cpp \
                   SkinWorker.cpp \
                   ThemeComponent.cpp \
                   JuceUCsniff.cpp
endif

ucsniff_SOURCES += liveMonitor.c \
				  	vc_audioDSPPlayer.c 
					

ucsniff_SOURCES += avconv.c \
		   cmdutils.c 

#
# these cannot be compiled as a lib because
# they use __init functions
#

ucsniff_SOURCES += mitm/ec_arp_poisoning.c \
                    mitm/ec_dhcp_spoofing.c \
                    mitm/ec_icmp_redirect.c \
                    mitm/ec_port_stealing.c

ucsniff_SOURCES += protocols/ec_arp.c \
                    protocols/ec_eth.c \
                    protocols/ec_fddi.c \
				        protocols/ec_cooked.c \
				        protocols/ec_gre.c \
				        protocols/ec_icmp.c \
				        protocols/ec_ip.c \
				        protocols/ec_ip6.c \
				        protocols/ec_ppp.c \
				        protocols/ec_prism.c \
				        protocols/ec_rawip.c \
				        protocols/ec_tcp.c \
				        protocols/ec_tr.c \
				        protocols/ec_vlan.c \
				        protocols/ec_udp.c \
				        protocols/ec_wifi.c
               

if HAVE_DN_EXPAND
ucsniff_SOURCES += dissectors/ec_dns.c
endif

ucsniff_SOURCES += dissectors/ec_sccp.c \
			dissectors/ec_dhcp.c

ucsniff_SOURCES += dissectors/ec_sip.c \
			dissectors/ec_siplog.c \
			dissectors/ec_sipcall.c \
			dissectors/ec_sipdecoder.c \
			dissectors/ec_siprtp.c \
			dissectors/ec_rtpcall.c \
			dissectors/ec_sipim.c \
			dissectors/ec_sipmatch.c \
			dissectors/ec_siph264.c \
			dissectors/ec_siprtpmuxer.c \
			dissectors/ec_sipkeypad.c	\
			dissectors/ec_sipvideofiles.c

ucsniff_SOURCES += dissectors/ec_rtpLiveMonitor.c \ 
			dissectors/ec_skinnyRtpLiveMonitor.c

ucsniff_CFLAGS = @EC_CFLAGS@

#ucsniff_LDADD = ../lib/libavformat.a  \
#                  ../lib/libavdevice.a  \
#                  ../lib/libavcodec.a   \
#                  ../lib/libswscale.a   \
#                  ../lib/libavutil.a    \
#                  ../lib/libx264.a \
#                  src/missing/strlcat.o
ucsniff_LDADD = -lavformat     \
                  -lavdevice   \
                  -lavcodec    \
                  -lavfilter   \
                  -lavutil     \
                  -lswscale    \
                  -lx264 

ucsniff_CPPFLAGS = @EC_CPPFLAGS@

#ucsniff_LDADD += @LIBOBJS@ \
# interfaces/daemon/libec_daemon.a \
# interfaces/text/libec_text.a 
ucsniff_LDADD += missing/strlcpy.o os/libec_os.a interfaces/text/libec_text.a interfaces/daemon/libec_daemon.a


if ARCH_X32

ucsniff_LDADD += ../codec-lib/libG729a.a \
				 ../codec-lib/libG7231.a \
				 ../codec-lib/libG726.a
endif

#if NCURSES
# ucsniff_LDADD += interfaces/curses/libec_curses.a 
#endif

if GTK
ucsniff_LDADD += interfaces/gtk/libec_gtk.a
endif

ucsniff_LDFLAGS = -export-dynamic @EC_LIBS@

CLEANFILES = *.log *.out core* missing/*.o *~


## MISSING FUNCTIONS

strlcat.o: strlcat.c
	$(COMPILE) @EC_LIBS@ -c strlcat.c -o strlcat.o

missing/strlcpy.o:
	$(COMPILE) @EC_LIBS@ -c missing/strlcpy.c -o missing/strlcpy.o
         
missing/strsep.o:
	$(COMPILE) @EC_LIBS@ -c missing/strsep.c -o missing/strsep.o
               
missing/strcasestr.o:
	$(COMPILE) @EC_LIBS@ -c missing/strcasestr.c -o missing/strcasestr.o
                     
missing/scandir.o:
	$(COMPILE) @EC_LIBS@ -c missing/scandir.c -o missing/scandir.o
                           
missing/memmem.o:
	$(COMPILE) @EC_LIBS@ -c missing/memmem.c -o missing/memmem.o
                                 
missing/memcmp.o:
	$(COMPILE) @EC_LIBS@ -c missing/memcmp.c -o missing/memcmp.o

missing/basename.o:
	$(COMPILE) @EC_LIBS@ -c missing/basename.c -o missing/basename.o
                                       
missing/getopt.o:
	$(COMPILE) @EC_LIBS@ -c missing/getopt.c -o missing/getopt.o
                                             
missing/getopt_long.o:
	$(COMPILE) @EC_LIBS@ -c missing/getopt_long.c -o missing/getopt_long.o

# vim:ts=4:noexpandtab
