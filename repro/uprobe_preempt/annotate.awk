# Decodes the DBG* lines of the repro. Origin IDs are handed out in config order:
# 1 is perf sampling, then probes: [uprobe/hit, kprobe/epoll] => 2 is uprobe, 3 is kprobe.
# Usage: awk -f annotate.awk trace.cpu.log trace.cpu.log   (two passes)
function oname(o) { return o == 2 ? "uprobe" : o == 3 ? "kprobe" : "origin" o }
function field(line, key,    m) {
  if (match(line, key "=[^ ]+")) return substr(line, RSTART + length(key) + 1, RLENGTH - length(key) - 1)
  return ""
}
function hex(s,    i, c, v) {
  v = 0; s = tolower(s)
  for (i = 1; i <= length(s); i++) { c = index("0123456789abcdef", substr(s, i, 1)) - 1; v = v * 16 + c }
  return v
}
FNR == 1 { pass++ }
pass == 1 && /DBGLOG/ {
  t = field($0, "tid"); w = hex(field($0, "what"))
  if (int(w / 65536) == 1) role[t] = oname(w % 65536)
}
pass == 1 && /DBGPREEMPT cpu=.*clobberer/ { role[field($0, "tid")] = oname(field($0, "origin")) }
pass == 1 && /DBGPREEMPT victim tid=/ { role[field($0, "tid")] = oname(field($0, "origin")) }
pass == 2 {
  sub(/bpf_trace_printk: /, ""); sub(/\.\.\.[0-9][0-9] /, "")
  if ($0 ~ /DBGLOG/) {
    t = field($0, "tid"); w = hex(field($0, "what")); ev = int(w / 65536); a = w % 65536
    if (ev == 1) d = "BEGIN trace, origin=" a " (" oname(a) ")"
    else if (ev == 2) d = "tail call -> " (a == 1 ? "unwind_native" : a == 0 ? "unwind_stop" : "prog " a)
    else d = "END (unwind_stop), frames=" a
    printf "  DBGLOG t=%sus  tid=%-7s %-7s %s\n", field($0, "t"), t, "[" role[t] "]", d
  } else {
    line = $0
    while (match(line, /origin=[0-9]+/)) {
      o = substr(line, RSTART + 7, RLENGTH - 7)
      out = out substr(line, 1, RSTART + RLENGTH - 1) "(" oname(o) ")"
      line = substr(line, RSTART + RLENGTH)
    }
    print out line; out = ""
  }
}
