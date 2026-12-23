// Obfuscations malware uses, for repX's tests (tools/make_obfus_fixtures.sh).
//
// Stack strings: text built a piece at a time in a stack buffer, so it is
// nowhere in the file's data. Each function below builds the string named
// in its comment.
//
// API hashing: functions found by a hash of their name rather than
// imported. Each constant's comment says the algorithm and name; they were
// computed by an independent Python implementation of each algorithm.
typedef unsigned u32;
typedef unsigned short u16;
extern int use(const volatile char *);
extern int use_wide(const volatile u16 *);
extern void *find_export(u32 hash);

// stack string: http://evil.test/a
int stack_url(void) {
  volatile unsigned long long s[3];
  s[0] = 0x2f2f3a7074746868ULL; // overwritten: the buffer holds the last store
  s[0] = 0x652f2f3a70747468ULL; // "http://e"
  s[1] = 0x747365742e6c6976ULL; // "vil.test"
  s[2] = 0x612f;                // "/a"
  return use((const volatile char *)s);
}

// stack string: cmd.exe /c whoami
int stack_command(void) {
  volatile char s[18];
  s[0] = 'c'; s[1] = 'm'; s[2] = 'd'; s[3] = '.'; s[4] = 'e'; s[5] = 'x'; s[6] = 'e'; s[7] = ' ';
  s[8] = '/'; s[9] = 'c'; s[10] = ' '; s[11] = 'w'; s[12] = 'h'; s[13] = 'o'; s[14] = 'a'; s[15] = 'm';
  s[16] = 'i'; s[17] = 0;
  return use(s);
}

// stack string: kernel32.dll (UTF-16)
int stack_wide(void) {
  volatile u16 s[13];
  s[0] = 'k'; s[1] = 'e'; s[2] = 'r'; s[3] = 'n'; s[4] = 'e'; s[5] = 'l'; s[6] = '3'; s[7] = '2';
  s[8] = '.'; s[9] = 'd'; s[10] = 'l'; s[11] = 'l'; s[12] = 0;
  return use_wide(s);
}

// stack string: Software\Run
int stack_words(void) {
  volatile u32 s[4];
  s[0] = 0x74666f53; s[1] = 0x65726177; s[2] = 0x6e75525c; s[3] = 0;
  return use((const volatile char *)s);
}

void *resolve(void **out) {
  out[0] = find_export(0xec0e4e8e); // ror13 LoadLibraryA
  out[1] = find_export(0x7c0dfcaa); // ror13 GetProcAddress
  out[2] = find_export(0x52a48d7e); // ror13z VirtualAlloc
  out[3] = find_export(0xaeb52e19); // djb2 CreateProcessA
  out[4] = find_export(0x8a5518b6); // sdbm InternetOpenA
  out[5] = find_export(0x419737d0); // fnv1a WinExec
  out[6] = find_export(0xff808c10); // crc32 CreateRemoteThread
  return out[0];
}

int is_wpm(u32 h) {
  return h == 0x6f22e8c8; // djb2 WriteProcessMemory
}

u32 hash_name(const char *s) {
  u32 h = 0;
  while (*s) h = ((h >> 13) | (h << 19)) + (unsigned char)*s++;
  return h;
}

// Encoded data: each array is its comment's text, encoded with the key
// given (by Python: XOR, ADD, or each byte rotated left).
// xor-hidden 0x5a: http://c2.example/gate.php
const unsigned char enc_url[] = {0x32, 0x2e, 0x2e, 0x2a, 0x60, 0x75, 0x75, 0x39, 0x68, 0x74, 0x3f, 0x22, 0x3b, 0x37, 0x2a, 0x36, 0x3f, 0x75, 0x3d, 0x3b, 0x2e, 0x3f, 0x74, 0x2a, 0x32, 0x2a};
// add-hidden 0x11: Mozilla/5.0 (Windows NT 10.0)
const unsigned char enc_agent[] = {0x5e, 0x80, 0x8b, 0x7a, 0x7d, 0x7d, 0x72, 0x40, 0x46, 0x3f, 0x41, 0x31, 0x39, 0x68, 0x7a, 0x7f, 0x75, 0x80, 0x88, 0x84, 0x31, 0x5f, 0x65, 0x31, 0x42, 0x41, 0x3f, 0x41, 0x3a};
// rol-hidden 3: powershell -nop -w hidden
const unsigned char enc_cmd[] = {0x83, 0x7b, 0xbb, 0x2b, 0x93, 0x9b, 0x43, 0x2b, 0x63, 0x63, 0x01, 0x69, 0x73, 0x7b, 0x83, 0x01, 0x69, 0xbb, 0x01, 0x43, 0x4b, 0x23, 0x23, 0x2b, 0x73};

void reveal_url(char *out) {
  for (unsigned i = 0; i < sizeof enc_url; i++) out[i] = enc_url[i] ^ 0x5a;
}
