/* Leaks are not the bug class this fleet fuzzes for: disable LeakSanitizer at build time
 * (ASan and UBSan stay fully active). Linked into every fuzz and -standalone binary. */
int __lsan_is_turned_off(void) { return 1; }
