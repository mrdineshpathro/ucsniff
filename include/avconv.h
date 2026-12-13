#ifndef __AVCONV_MAIN__
#define __AVCONV_MAIN__


#define DEBUG_STMT() printf("%s:  \n", __PRETTY_FUNCTION__)

extern const int MAX_ARGS;
extern const char* AV_TOOL;
extern const char* AV_DEFAULT_AUDIOIN_OPTIONS;
extern const char* AV_DEFAULT_VIDEOIN_OPTIONS;
extern const char* AV_DEFAULT_AVOUT_OPTIONS;
extern const char* AV_DEFAULT_INPUT_OPTION;

void createForwardStreamVideoFiles(char *, char *,char *,char *);
void createReverseStreamVideoFiles(char *, char *, char *,char *);

int buildArgArray(char *argArray[], const char *args, int argIdx);
const char* get_av_options(char* options, const char* defaultOptions);
char* add_av_arg(const char* avArg);
int avconv_main(int argc, char* argv[]);

#endif //__AVCONV_MAIN__
