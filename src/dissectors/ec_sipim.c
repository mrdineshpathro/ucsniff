#include <targets.h>

int check_OCSContentType(u_char *);
int parseOCSIMText(u_char *);

/* We have support only for OCS IM eavesdropping */

int check_OCSContentType(u_char *msg){

        u_char *result = NULL;
        u_char *end = NULL;
        u_char *buffer;
        u_char string[] = "text/rtf";

        if((result = strstr((char *)msg,"Content-Type:")) != NULL){

                result = result + strlen("Content-Type: ");
                if((end = strstr((char *)result,"\r\n")) != NULL){

                        int length = end - result;
                        buffer = (u_char *) malloc ((length + 1)*sizeof(u_char));
                        memset(buffer,'\0',(length + 1)*sizeof(u_char));
                        memcpy(buffer,result,length);
                        if(!memcmp(buffer,string,length)){
                                free(buffer);
                                return 1;
                        }
                }
        }
return -1;     
}

/* This function parses the OCS IM text and stores the IM content in the global uri struct */

int parseOCSIMText(u_char *msg){

        u_char *result;
        u_char *end;
        u_char string[] = "\\viewkind4\\uc1\\pard\\tx720\\cf1\\f0\\fs20 "; /* I don't know what this value represents, but all OCS IM text follow this. If you guys know what it means please tell me know */

        if((result = strstr((char *)msg,(char *)string)) != NULL){

                result = result + strlen(string);
                if((end = strstr(result,"\\f1\\par\r\n")) != NULL){

                        int length = end - result;
                        uri_obj.ocsIM = (u_char *)malloc((length + 1)*sizeof(u_char));
                        memset(uri_obj.ocsIM,'\0',(length + 1));
                        memcpy(uri_obj.ocsIM,result,length);
                        return 1;
                }
                else if((end = strstr(result,"\\par\r\n")) != NULL){

                        int length = end - result;
                        uri_obj.ocsIM = (u_char *)malloc((length + 1)*sizeof(u_char));
                        memset(uri_obj.ocsIM,'\0',(length + 1));
                        memcpy(uri_obj.ocsIM,result,length);
                        return 1;
                }
        }
        return -1;

}
