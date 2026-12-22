int ext(int);
int ext2(int, int);

__attribute__((noinline)) static int inner(int a) { return a * 3 + 1; }

int t1(int a) { return ext(a + 1); }
int t2(int a) { return inner(a + 2); }
int c1(int a) { return ext(a + 1) + 1; }
int c2(int a) { return a == 7 ? ext2(a, 3) : a; }
