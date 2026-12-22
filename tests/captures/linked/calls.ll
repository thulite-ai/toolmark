declare i32 @memcmp(ptr, ptr, i64)
declare double @g(double)
define i32 @cmp(ptr %a, ptr %b) {
  %r = call i32 @memcmp(ptr %a, ptr %b, i64 32)
  %z = add i32 %r, 1
  ret i32 %z
}
define i32 @tail(ptr %a, ptr %b) {
  %r = tail call i32 @memcmp(ptr %a, ptr %b, i64 32)
  ret i32 %r
}
define double @soft(double %a, double %b) {
  %r = fdiv double %a, %b
  ret double %r
}
define i64 @loop(ptr %p, i64 %n) {
entry:
  br label %l
l:
  %i = phi i64 [0, %entry], [%j, %m]
  %s = phi i64 [0, %entry], [%t2, %m]
  %q = getelementptr i64, ptr %p, i64 %i
  %v = load volatile i64, ptr %q
  %c = icmp eq i64 %v, 0
  br i1 %c, label %k, label %m
k:
  %u = load volatile i64, ptr %p
  br label %m
m:
  %t = phi i64 [%v, %l], [%u, %k]
  %t2 = add i64 %s, %t
  %j = add i64 %i, 1
  %d = icmp eq i64 %j, %n
  br i1 %d, label %e, label %l
e:
  ret i64 %t2
}
