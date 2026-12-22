declare i32 @memcmp(ptr, ptr, i64)
declare i64 @__udivti3(i64, i64)
define i1 @tag_eq(ptr %a, ptr %b) {
  %r = call i32 @memcmp(ptr %a, ptr %b, i64 32) nobuiltin
  %z = icmp eq i32 %r, 0
  ret i1 %z
}
define i64 @reduce(i64 %a, i64 %b) {
  %r = call i64 @__udivti3(i64 %a, i64 %b)
  %s = add i64 %r, 1
  ret i64 %s
}
