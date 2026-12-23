/* Launch the ASan VM after dropping detect_leaks, which Windows ASan rejects. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <wchar.h>

static void strip_detect_leaks(void) {
    const char *opt = getenv("ASAN_OPTIONS");
    char out[1024];
    size_t o = 0;
    const char *p;
    if (!opt) return;
    p = opt;
    while (*p) {
        const char *start = p;
        size_t n;
        while (*p && *p != ':') p++;
        n = (size_t)(p - start);
        if (!(n >= 12 && strncmp(start, "detect_leaks", 12) == 0)) {
            if (o && o + 1 < sizeof out) out[o++] = ':';
            if (o + n < sizeof out) {
                memcpy(out + o, start, n);
                o += n;
            }
        }
        if (*p == ':') p++;
    }
    out[o] = 0;
    SetEnvironmentVariableA("ASAN_OPTIONS", out[0] ? out : NULL);
}

/* Append one argument quoted per the CommandLineToArgvW rules: backslashes before a quote or the
 * closing quote are doubled, embedded quotes are escaped. Returns 0 if it does not fit. */
static int append_quoted(char *cmd, size_t cap, const char *arg) {
    size_t o = strlen(cmd);
    size_t bs = 0;
    const char *p;
#define PUT(c) do { if (o + 1 >= cap) return 0; cmd[o++] = (char)(c); } while (0)
    if (o) PUT(' ');
    PUT('"');
    for (p = arg; *p; p++) {
        if (*p == '\\') { bs++; continue; }
        if (*p == '"') {
            size_t k;
            for (k = 0; k < bs * 2 + 1; k++) PUT('\\');
            PUT('"');
        } else {
            size_t k;
            for (k = 0; k < bs; k++) PUT('\\');
            PUT(*p);
        }
        bs = 0;
    }
    {
        size_t k;
        for (k = 0; k < bs * 2; k++) PUT('\\');
    }
    PUT('"');
    cmd[o] = 0;
    return 1;
#undef PUT
}

int wmain(int argc, wchar_t **wargv) {
    wchar_t wself[32768];
    char self[32768 * 3];
    char real[32768 * 3];
    wchar_t *wcmd;
    size_t n, i;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    DWORD code = 1;
    DWORD wn;
    char **argv = (char **)calloc((size_t)argc + 1, sizeof(char *));
    if (!argv) return 1;
    for (i = 0; i < (size_t)argc; i++) {
        int len = WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, NULL, 0, NULL, NULL);
        if (len <= 0) return 1;
        argv[i] = (char *)malloc((size_t)len);
        if (!argv[i] || WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, argv[i], len, NULL, NULL) <= 0) return 1;
    }
    strip_detect_leaks();
    wn = GetModuleFileNameW(NULL, wself, 32768);
    if (wn == 0 || wn >= 32768) return 1;
    if (WideCharToMultiByte(CP_UTF8, 0, wself, -1, self, (int)sizeof self, NULL, NULL) <= 0) return 1;
    n = strlen(self);
    if (n > 4 && _stricmp(self + n - 4, ".exe") == 0) self[n - 4] = 0;
    if (snprintf(real, sizeof real, "%s_real.exe", self) >= (int)sizeof real) return 1;
    {
        /* worst case every byte becomes two, plus quotes and spaces */
        size_t need = strlen(real) * 2 + 4;
        for (i = 1; i < (size_t)argc; i++) need += strlen(argv[i]) * 2 + 4;
        wcmd = NULL;
        {
            char *cmd = (char *)malloc(need);
            int ok = 1;
            if (!cmd) return 1;
            cmd[0] = 0;
            ok = append_quoted(cmd, need, real);
            for (i = 1; ok && i < (size_t)argc; i++) ok = append_quoted(cmd, need, argv[i]);
            if (!ok) { free(cmd); fprintf(stderr, "command line too long\n"); return 1; }
            n = (size_t)MultiByteToWideChar(CP_UTF8, 0, cmd, -1, NULL, 0);
            wcmd = n ? (wchar_t *)malloc(n * sizeof(wchar_t)) : NULL;
            if (!wcmd || MultiByteToWideChar(CP_UTF8, 0, cmd, -1, wcmd, (int)n) <= 0) { free(cmd); return 1; }
            free(cmd);
        }
    }
    {
        wchar_t *wreal;
        int rn = MultiByteToWideChar(CP_UTF8, 0, real, -1, NULL, 0);
        wreal = rn ? (wchar_t *)malloc((size_t)rn * sizeof(wchar_t)) : NULL;
        if (!wreal || MultiByteToWideChar(CP_UTF8, 0, real, -1, wreal, rn) <= 0) return 1;
        memset(&si, 0, sizeof si);
        si.cb = sizeof si;
        memset(&pi, 0, sizeof pi);
        if (!CreateProcessW(wreal, wcmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
            fprintf(stderr, "cannot start %s (%lu)\n", real, (unsigned long)GetLastError());
            return 1;
        }
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return (int)code;
}
