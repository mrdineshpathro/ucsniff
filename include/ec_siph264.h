#include <targets.h>

struct AggregateNAL{

        u_char *buffer;
        int bufferLength;
        int dondistance;

        struct AggregateNAL *next;
};

struct naluHeader{
                unsigned forbidden:1;
                unsigned nri:2;
                unsigned type:5;
};

void bubblesortAggregateNALDON(struct AggregateNAL **);
void parseH264FUANAL(struct naluHeader *, u_char **, int *, int *, int *, int *);
void parseH264STAPANAL(u_char **,rtpSIP *,int, char *, FILE *, int *, int *,int,struct sniff_rtp*);
void parseH264STAPBNAL(u_char **,rtpSIP *,int, char *, FILE *, int *, int *,int,struct sniff_rtp*);
void parseH264MTAPNAL(u_char **, rtpSIP *, int, char *, FILE *, int *, int *, int,int,struct sniff_rtp*);
void parseH264STAPANALSkinny(u_char **,rtpSKINNY *,int, char *, FILE *, int *, int *,int,struct sniff_rtp*);
void parseH264STAPBNALSkinny(u_char **,rtpSKINNY *,int, char *, FILE *, int *, int *,int,struct sniff_rtp*);
void parseH264MTAPNALSkinny(u_char **, rtpSKINNY *, int, char *, FILE *, int *, int *, int,int,struct sniff_rtp*);
