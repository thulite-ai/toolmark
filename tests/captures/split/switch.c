extern int g(int), h(int), k(int), l(int), m(int);
extern void die(void) __attribute__((noreturn, cold));
unsigned f(unsigned op, unsigned a, unsigned b) {
    switch (op) {
    case 0: return g(a) + 1;
    case 1: return a / b;
    case 2: return h(a) * 3;
    case 3: return k(a) - 7;
    case 4: return l(a) ^ 9;
    case 5: return m(a) + b;
    default: return 0;
    }
}
unsigned c(unsigned a, unsigned b) {
    if (__builtin_expect(b > 1000, 0)) { g(a / b); die(); }
    return a + b;
}
