#include <targets.h>

int check_keypadHeader(char *msg);
int getKeypadDigit(char *msg);

/* We support keypad button eavesdropping only from INFO SIP messages */

int check_keypadHeader(char *msg)
{

        char *result = NULL;
        char *end = NULL;
        char *buffer;
        char string[] = "application/dtmf-relay";

        if((result = strstr(msg,"Content-Type:")) != NULL)
	{

                result = result + strlen("Content-Type: ");
                if((end = strstr((char *)result,"\r\n")) != NULL)
		{

                        int length = end - result;
                        buffer = (char *) malloc ((length + 1)*sizeof(char));
                        memset(buffer,'\0',(length + 1)*sizeof(char));
                        memcpy(buffer,result,length);
                        if(!memcmp(buffer,string,length))
			{
                                free(buffer);
                                return 1;
                        }
                }
        }
	return -1;     
}

/* This function parses the keypad digit dialed by sip phone and stores the keypad digit content in the global uri struct */

int getKeypadDigit(char *msg)
{

        char *result;
        char *end;
        char string[] = "Signal=";

        if((result = strstr(msg,(char *)string)) != NULL)
	{

                result = result + strlen(string);
                //if((end = strstr(result,"\r\n")) != NULL)
		{
						
						//result += 1;
                        //int length = end - result;
						int length = 1;
                        uri_obj.keypadDigit = (char *)malloc((length + 1)*sizeof(char));
                        memset(uri_obj.keypadDigit,'\0',(length + 1));
                        memcpy(uri_obj.keypadDigit,result,length);
                        return 1;
                }
        }
        return -1;
}
