SECTIONS {
  .dynsym 0x1000 : { *(.dynsym) }
  .dynstr : { *(.dynstr) }
  .hash : { *(.hash) }
  .rela.plt : { *(.rela.plt) }
  .text 0x10000 : { *(.text.near) }
  .far 0x20000000 : { *(.text.far) }
  .plt 0x20010000 : { *(.plt) }
  .dynamic 0x20020000 : { *(.dynamic) }
  .got.plt : { *(.got.plt) }
}
