#define _GNU_SOURCE
#include "ppmc.h"
#include "sha256.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
/* reads hex lines on stdin, prints global_bpb max_window_bpb milli per line */
int main(void){ char *line=NULL; size_t cap=0; ssize_t l; ppmc_model *m=ppmc_default_model();
 while((l=getline(&line,&cap,stdin))>0){ size_t n=0; uint8_t *b;
  while(l>0&&(line[l-1]=='\n'||line[l-1]=='\r')) line[--l]=0;
  b=(uint8_t*)malloc(strlen(line)/2+1);
  if(hex_decode(line,b,strlen(line)/2+1,&n)){printf("bad\n");free(b);continue;}
  { double w=ppmc_max_window_bpb(m,b,n,48,16);
    printf("%.17g %.17g %ld\n", ppmc_global_bpb(m,b,n), w, py_round_to_long(w*1000.0)); }
  free(b);}
 return 0;}
