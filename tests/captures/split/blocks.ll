target triple = "x86_64-unknown-linux-gnu"
declare void @note(i32)
define i32 @f(i32 %a, i32 %b) {
entry:
  %c = icmp ugt i32 %b, 1000
  br i1 %c, label %cold, label %out
cold:
  %d = udiv i32 %a, %b
  call void @note(i32 %d)
  br label %out
out:
  %r = phi i32 [ %a, %entry ], [ %d, %cold ]
  %s = add i32 %r, %b
  ret i32 %s
}
