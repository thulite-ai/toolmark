extern void note(unsigned) __attribute__((cold));
extern unsigned g(unsigned);
unsigned f(unsigned a, unsigned b) {
    unsigned r = g(a) + b;
    if (b > 1000) { note(a / b); r += 3; note(r); }
    return r * 5;
}
