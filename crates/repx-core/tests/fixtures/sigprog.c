/* A program that uses siglib.c's functions, linked with libsig.a. */
extern unsigned sig_strlen(const char *), sig_crc32(const unsigned char *, unsigned long), sig_fnv1a(const char *);
extern int sig_strcmp(const char *, const char *), sig_atoi(const char *), sig_find(const int *, int, int), sig_check(const char *, int);
extern void *sig_memset(void *, int, unsigned long), *sig_memcpy(void *, const void *, unsigned long);
extern void sig_sort(int *, int);
__attribute__((visibility("default"))) int prog_main(const char *arg, int *buf, int n) {
  char tmp[64];
  sig_memset(tmp, 0, sizeof tmp);
  sig_memcpy(tmp, arg, sig_strlen(arg) < 63 ? sig_strlen(arg) : 63);
  sig_sort(buf, n);
  int at = sig_find(buf, n, sig_atoi(tmp));
  return sig_check("prog", at) + (int)sig_crc32((const unsigned char *)tmp, 8) + (int)sig_fnv1a(arg) + sig_strcmp(tmp, arg);
}
