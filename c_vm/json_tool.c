#include "json_canon.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(void){ sbuf in; int c; char err[128]; js_val *v; char *o;
 sbuf_init(&in); while((c=getchar())!=EOF) sbuf_putc(&in,(char)c);
 v=js_parse(in.data?in.data:"", in.len, err, sizeof err);
 if(!v){fprintf(stderr,"parse error: %s\n",err); return 1;}
 o=js_canon_str(v); fwrite(o,1,strlen(o),stdout); return 0;}
