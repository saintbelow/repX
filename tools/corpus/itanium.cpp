// Source for repX's Itanium demangling corpus: tools/make_demangle_corpus.py
// compiles it with clang++ and keeps every symbol with llvm-cxxfilt's reading.
#include <string>
#include <vector>
#include <map>
#include <memory>
#include <functional>
#include <unordered_map>
#include <tuple>
#include <utility>
#include <optional>
#include <variant>
#include <array>
#include <sstream>
#include <algorithm>

namespace net {
struct Packet { int id; char tag[4]; double weight; };
enum class Kind : unsigned char { A, B };
union Word { int i; float f; };
struct Base { virtual ~Base(); virtual int size() const = 0; virtual void reset() {} };
struct Derived : Base { int size() const override; void reset() override; int n = 0; };
struct Other { virtual ~Other(); virtual void ping(); };
struct Multi : Derived, Other { void ping() override; int size() const override; };
struct VBase { virtual ~VBase(); int v; };
struct VLeft : virtual VBase { virtual void l(); };
struct VRight : virtual VBase { virtual void r(); };
struct Diamond : VLeft, VRight { void l() override; void r() override; };
Base::~Base() {}
int Derived::size() const { return n; }
void Derived::reset() { n = 0; }
Other::~Other() {}
void Other::ping() {}
void Multi::ping() {}
int Multi::size() const { return 2; }
VBase::~VBase() {}
void VLeft::l() {}
void VRight::r() {}
void Diamond::l() {}
void Diamond::r() {}

template <typename T, int N> struct Ring {
  T items[N];
  int head = 0;
  void push(const T& t) { items[head++ % N] = t; }
  template <typename F> int count_if(F f) const { int c = 0; for (auto& x : items) c += f(x); return c; }
  static Ring* make() { return new Ring; }
  T& operator[](int i) { return items[i % N]; }
  Ring& operator+=(const Ring&) { return *this; }
  bool operator==(const Ring&) const { return true; }
  explicit operator bool() const { return head; }
};

int handle(Packet* p, const Packet& q, Packet&& r, Kind k, Word w) { return p->id + q.id + r.id + (int)k + w.i; }
long sum(const std::vector<int>& v) { long s = 0; for (int x : v) s += x; return s; }
std::string name_of(const std::map<std::string, int>& m, int want) { for (auto& [k, v] : m) if (v == want) return k; return {}; }
void apply(void (*cb)(int, const char*), int (Packet::*field), int (Base::*method)() const) { (void)cb; (void)field; (void)method; }
int table(int (&rows)[8][4], char (*name)[16], const volatile int* restrict_like) { return rows[0][0] + (*name)[0] + *restrict_like; }
std::unique_ptr<Base> make_base(std::shared_ptr<Derived> d, std::weak_ptr<Other> o) { (void)o; return std::unique_ptr<Base>(new Derived(*d)); }
std::function<int(int)> adder(int n) { return [n](int x) { return x + n; }; }
std::optional<std::tuple<int, std::string, double>> parse(std::string_view s) { if (s.empty()) return std::nullopt; return std::make_tuple(1, std::string(s), 2.0); }
std::variant<int, float, std::string> pick(int i) { if (i) return 1; return 2.0f; }
std::array<std::pair<int, char>, 3> pairs() { return {}; }
std::unordered_map<int, std::vector<std::string>> group(const std::vector<std::string>& words) { std::unordered_map<int, std::vector<std::string>> g; for (auto& w : words) g[w.size()].push_back(w); return g; }
std::string render(double d) { std::ostringstream o; o << d; return o.str(); }
template <typename... Ts> int count(Ts... ts) { return sizeof...(ts); }
template <typename T> auto twice(T t) -> decltype(t + t) { return t + t; }
template <auto V> int value() { return V; }
template <template <typename> class C> int wrap(C<int>* c) { return c != nullptr; }
template <typename T> struct Box { T t; };
int use_templates() {
  Ring<int, 4> r; r.push(3);
  int c = r.count_if([](int x) { return x > 2; });
  Ring<Packet, 2>* m = Ring<Packet, 2>::make();
  (*m)[0].id = c; *m += *m;
  bool b = *m == *m && static_cast<bool>(r);
  delete m;
  return c + count(1, 2.0, 'c', "s", nullptr) + twice(2) + (int)twice(1.5f) + value<5>() + value<'x'>() + wrap<Box>(nullptr) + b;
}
namespace {
int hidden(int x) { static int calls = 0; return x + ++calls; }
struct Local { int go() const; };
int Local::go() const { return 4; }
}
int use_hidden() { Local l; return hidden(1) + l.go(); }
inline namespace v2 { int versioned(char16_t a, char32_t b, wchar_t c, char8_t d) { return a + b + c + d; } }
int numbers(signed char a, unsigned char b, short c, unsigned short d, unsigned e, long long f, unsigned long long g, __int128 h, unsigned __int128 i, float j, long double k, bool l, __fp16* m) { return a + b + c + d + e + f + g + (int)h + (int)i + j + k + l + (m != nullptr); }
void* operator_user(size_t n);
struct Fancy {
  Fancy(); Fancy(const Fancy&); Fancy(Fancy&&) noexcept; ~Fancy();
  Fancy& operator=(const Fancy&); Fancy& operator=(Fancy&&);
  int operator()(int) const &; int operator()(int) &&;
  Fancy operator-() const; Fancy operator~() const; bool operator!() const;
  Fancy& operator++(); Fancy operator++(int); Fancy* operator->();
  int operator<=>(const Fancy&) const; int operator%(int) const; int operator^(int) const; int operator<<(int) const; int operator>>(int) const; int operator&&(int) const; int operator,(int) const;
  void* operator new(size_t); void operator delete(void*); void* operator new[](size_t); void operator delete[](void*);
  operator const char*() const; operator long() const;
  static int counter; static thread_local int per_thread;
};
Fancy::Fancy() {} Fancy::Fancy(const Fancy&) {} Fancy::Fancy(Fancy&&) noexcept {} Fancy::~Fancy() {}
Fancy& Fancy::operator=(const Fancy&) { return *this; } Fancy& Fancy::operator=(Fancy&&) { return *this; }
int Fancy::operator()(int x) const & { return x; } int Fancy::operator()(int x) && { return -x; }
Fancy Fancy::operator-() const { return *this; } Fancy Fancy::operator~() const { return *this; } bool Fancy::operator!() const { return false; }
Fancy& Fancy::operator++() { return *this; } Fancy Fancy::operator++(int) { return *this; } Fancy* Fancy::operator->() { return this; }
int Fancy::operator<=>(const Fancy&) const { return 0; } int Fancy::operator%(int) const { return 0; } int Fancy::operator^(int) const { return 0; } int Fancy::operator<<(int) const { return 0; } int Fancy::operator>>(int) const { return 0; } int Fancy::operator&&(int) const { return 0; } int Fancy::operator,(int) const { return 0; }
void* Fancy::operator new(size_t n) { return ::operator new(n); } void Fancy::operator delete(void* p) { ::operator delete(p); } void* Fancy::operator new[](size_t n) { return ::operator new[](n); } void Fancy::operator delete[](void* p) { ::operator delete[](p); }
Fancy::operator const char*() const { return ""; } Fancy::operator long() const { return 1; }
int Fancy::counter = 0; thread_local int Fancy::per_thread = 0;
long double operator""_km(long double v) { return v * 1000; }
unsigned long long operator""_n(unsigned long long v) { return v; }
const char* lit() { static const char* s = "lit"; return s; }
int guarded() { static std::string once = "x"; return once.size(); }
int vectors(float __attribute__((vector_size(16))) a, int __attribute__((ext_vector_type(4))) b) { return a[0] + b[0]; }
}

extern "C" int plain_c(int x) { return x; }
int global_counter = 3;
namespace net { const int tables[3] = {1, 2, 3}; }
int main() { return net::use_templates() + net::use_hidden() + (int)net::sum({1}) + net::guarded(); }
