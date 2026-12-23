// Source for repX's Microsoft C++ demangling corpus: tools/make_demangle_corpus.py
// compiles it for 64-bit and 32-bit Windows and keeps llvm-undname's reading.
typedef decltype(sizeof(0)) size_t;
void* operator new(size_t, void* p) noexcept { return p; }
namespace net {
struct Packet { int id; char tag[4]; double weight; };
enum class Kind : unsigned char { A, B };
enum Plain { X, Y };
union Word { int i; float f; };
class Base { public: virtual ~Base(); virtual int size() const = 0; virtual void reset() {} protected: static int made; private: int secret = 0; };
class Derived : public Base { public: int size() const override; void reset() override; private: void hide(); };
struct Other { virtual ~Other(); virtual void __stdcall ping(); };
struct Multi : Derived, Other { void __stdcall ping() override; int size() const override; };
struct VBase { virtual ~VBase(); int v; };
struct VLeft : virtual VBase { virtual void l(); };
struct VRight : virtual VBase { virtual void r(); };
struct Diamond : VLeft, VRight { void l() override; void r() override; };
Base::~Base() {}
int Base::made = 0;
int Derived::size() const { return 1; }
void Derived::reset() { hide(); }
void Derived::hide() {}
Other::~Other() {}
void __stdcall Other::ping() {}
void __stdcall Multi::ping() {}
int Multi::size() const { return 2; }
VBase::~VBase() {}
void VLeft::l() {}
void VRight::r() {}
void Diamond::l() {}
void Diamond::r() {}
template <typename T, int N> struct Ring {
  T items[N]; int head = 0;
  void push(const T& t) { items[head++ % N] = t; }
  static Ring* make() { return new Ring; }
  T& operator[](int i) { return items[i % N]; }
  Ring& operator+=(const Ring&) { return *this; }
  bool operator==(const Ring&) const { return true; }
  explicit operator bool() const { return head != 0; }
};
template <typename T> struct Box { T t; Box(T x) : t(x) {} ~Box() {} };
int handle(Packet* p, const Packet& q, Packet&& r, Kind k, Word w, Plain e) { return p->id + q.id + r.id + (int)k + w.i + e; }
void apply(void (*cb)(int, const char*), int Packet::*field, int (Base::*method)() const) { (void)cb; (void)field; (void)method; }
int table(int (&rows)[8][4], char (*name)[16], const volatile int* v) { return rows[0][0] + (*name)[0] + *v; }
int __cdecl c_call(int a) { return a; }
int __stdcall std_call(int a, short b) { return a + b; }
int __fastcall fast_call(int a, long long b) { return a + (int)b; }
int __vectorcall vec_call(float a, double b) { return (int)(a + b); }
int numbers(signed char a, unsigned char b, short c, unsigned short d, unsigned e, long f, unsigned long g, long long h, unsigned long long i, float j, double k, long double l, bool m, wchar_t n, char16_t o, char32_t p, decltype(nullptr) q) { return a + b + c + d + e + f + g + h + i + j + k + l + m + n + o + p + (q == nullptr); }
template <typename... Ts> int count(Ts... ts) { return sizeof...(ts); }
template <typename T> auto twice(T t) -> decltype(t + t) { return t + t; }
template <int V> int value() { return V; }
template <typename T> struct Holder { template <typename U> static U cast(T t) { return (U)t; } };
struct Fancy {
  Fancy(); Fancy(const Fancy&); Fancy(Fancy&&) noexcept; ~Fancy();
  Fancy& operator=(const Fancy&); Fancy& operator=(Fancy&&);
  int operator()(int) const; Fancy operator-() const; Fancy operator~() const; bool operator!() const;
  Fancy& operator++(); Fancy operator++(int); Fancy* operator->();
  int operator%(int) const; int operator^(int) const; int operator<<(int) const; int operator>>(int) const; int operator&&(int) const; int operator,(int) const; int operator<(int) const; int operator>=(int) const; int operator!=(int) const; int operator->*(int) const;
  void* operator new(size_t); void operator delete(void*); void* operator new[](size_t); void operator delete[](void*);
  operator const char*() const; operator long() const;
  static int counter; static const double ratio;
  virtual void hook() volatile;
};
Fancy::Fancy() {} Fancy::Fancy(const Fancy&) {} Fancy::Fancy(Fancy&&) noexcept {} Fancy::~Fancy() {}
Fancy& Fancy::operator=(const Fancy&) { return *this; } Fancy& Fancy::operator=(Fancy&&) { return *this; }
int Fancy::operator()(int x) const { return x; } Fancy Fancy::operator-() const { return *this; } Fancy Fancy::operator~() const { return *this; } bool Fancy::operator!() const { return false; }
Fancy& Fancy::operator++() { return *this; } Fancy Fancy::operator++(int) { return *this; } Fancy* Fancy::operator->() { return this; }
int Fancy::operator%(int) const { return 0; } int Fancy::operator^(int) const { return 0; } int Fancy::operator<<(int) const { return 0; } int Fancy::operator>>(int) const { return 0; } int Fancy::operator&&(int) const { return 0; } int Fancy::operator,(int) const { return 0; } int Fancy::operator<(int) const { return 0; } int Fancy::operator>=(int) const { return 0; } int Fancy::operator!=(int) const { return 0; } int Fancy::operator->*(int) const { return 0; }
void* Fancy::operator new(size_t n) { static char pool[64]; return pool + n * 0; } void Fancy::operator delete(void*) {} void* Fancy::operator new[](size_t n) { static char pool[64]; return pool + n * 0; } void Fancy::operator delete[](void*) {}
Fancy::operator const char*() const { return ""; } Fancy::operator long() const { return 1; }
void Fancy::hook() volatile {}
int Fancy::counter = 0; const double Fancy::ratio = 1.5;
namespace { int hidden(int x) { static int calls = 0; return x + ++calls; } }
int use_all() {
  Ring<int, 4> r; r.push(3);
  Ring<Packet, 2>* m = Ring<Packet, 2>::make();
  (*m)[0].id = 1; *m += *m;
  bool b = *m == *m && static_cast<bool>(r);
  Box<double> bx(2.0); Box<Box<int>*> bb(nullptr);
  auto lam = [b](int x) { return x + b; };
  return count(1, 2.0, 'c', "s") + twice(2) + (int)twice(1.5f) + value<5>() + value<-7>() + hidden(1) + lam(2) + Holder<long>::cast<short>(3) + (int)bx.t + (bb.t == nullptr);
}
Packet* table_of[3];
const char* const names[] = {"a", "b"};
int (*hooks[2])(int) = {c_call, c_call};
}
extern "C" int plain_c(int x) { return x; }
int main() { return net::use_all(); }

// More shapes: nested templates, arrays, function pointers, member pointers,
// enums and unions in signatures, static and protected members, operators.
namespace deep { namespace er {
template <typename A, typename B> struct Pair { A a; B b; };
template <typename T> struct List { T* items; int n; List<T>* next; };
enum Color { Red, Green };
enum class Wide : long long { Big = 1LL << 40 };
union Bits { unsigned u; float f; };
class Shape {
 public:
  Shape(int, double);
  virtual ~Shape();
  virtual double area() const;
  static Shape* create(const char* kind);
  Shape& operator=(const Shape&);
  bool operator<(const Shape&) const;
  int operator[](int) const;
  operator bool() const;
 protected:
  void grow(float by);
  static int count;
 private:
  int sides;
};
Shape::Shape(int, double) {}
Shape::~Shape() {}
double Shape::area() const { return 0; }
Shape* Shape::create(const char*) { return nullptr; }
Shape& Shape::operator=(const Shape&) { return *this; }
bool Shape::operator<(const Shape&) const { return false; }
int Shape::operator[](int) const { return 0; }
Shape::operator bool() const { return true; }
void Shape::grow(float) {}
int Shape::count = 0;
Pair<int, List<char>*> make_pair(Pair<int, char> p, List<Pair<short, long>>& l) { (void)p; (void)l; return {}; }
int arrays(int (*grid)[3], char (&name)[8], const int* const* rows) { return grid[0][0] + name[0] + **rows; }
void (*pick(int which))(int) { (void)which; return nullptr; }
int (Shape::*getter())() const { return nullptr; }
double Shape::*field() { return nullptr; }
Color shade(Color c, Wide w, Bits b) { (void)w; (void)b; return c; }
void variadic(int n, ...) { (void)n; }
long long wide(unsigned long long a, signed char b, wchar_t c) { return (long long)a + b + c; }
const volatile int* cv(volatile int& r) { return &r; }
template <typename T> T identity(T t) { return t; }
template <typename T, unsigned N> unsigned size_of(T (&)[N]) { return N; }
template <typename... Ts> struct Tuple {};
void take(Tuple<>, Tuple<int>, Tuple<int, char, double>) {}
int use() {
  int a[4] = {}; char n[8] = {};
  Shape* s = Shape::create("x");
  return identity(3) + (int)identity(2.5) + (int)size_of(a) + (int)size_of(n) + (s == nullptr);
}
} }
