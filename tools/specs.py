# Case specs. Each loop needs a real invariant: the loop condition alone must NOT keep every access in bounds.
S = []
def case(id, title, risk, diff, tmpl, src, defs, pre, loop, body, ref, havoc, objs, init='', post='', top='', incl=(), extra=''):
    S.append(dict(id=id, title=title, risk=risk, diff=diff, tmpl=tmpl, src=src, defs=defs, pre=pre, init=init,
                  loop=loop, body=body, post=post, ref=ref, havoc=havoc, objs=objs, top=top, incl=list(incl), extra=extra))
U = lambda v, hint=None: (v, 'u', hint)
I = lambda v, hint=None: (v, 'i', hint)
P = lambda v, base, maxb, hint=None: (v, 'p', base, maxb, hint)
O = lambda name, size, fill=1: (name, size, fill)
SO = lambda p, b: f"__CPROVER_same_object({p}, {b})"
OFF = lambda p: f"__CPROVER_POINTER_OFFSET({p})"

# ---------------- P1 fixed-count copy (Juliet CWE-121/122 via CWE-805)
J805 = "Juliet CWE-805 (CWE-121/122)"
case('P1_1','fixed-count copy with != loop test','out-of-bounds write','easy','T1',J805,{'N':64},
 "int dst[N];\nint src[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned i;",
 ('for','i = 0','i != n','i++'), "dst[i] = src[i];", "i <= n", [U('i')], [O('dst','sizeof(dst)',0),O('src','sizeof(src)')])
case('P1_2','copy driven by a remaining-count','out-of-bounds write','medium','T2',J805,{'CAP':48},
 "char dst[CAP];\nchar src[CAP];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= CAP);\n\nunsigned i = 0;\nunsigned rem = n;",
 ('while','rem > 0'), "dst[i] = src[i];\ni++;\nrem--;", "i <= n && i + rem == n", [U('i'),U('rem','n - i')], [O('dst','sizeof(dst)',0),O('src','sizeof(src)')])
case('P1_3','copy with a separate write index','out-of-bounds write','medium','T2',J805,{'N':32},
 "long dst[N];\nlong src[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned r;\nunsigned w = 0;",
 ('for','r = 0','r < n','r++'), "dst[w] = src[r];\nw++;", "r <= n && w == r", [U('r'),U('w','r')], [O('dst','sizeof(dst)',0),O('src','sizeof(src)')])
case('P1_4','fixed-count copy into the smaller of two buffers','out-of-bounds write','easy','T1',J805,{'DST_CAP':50,'SRC_CAP':100},
 "double out[DST_CAP];\ndouble in[SRC_CAP];\nunsigned len = nondet_uint();\n__CPROVER_assume(len <= DST_CAP);\n\nunsigned k;",
 ('for','k = 0','k != len','k++'), "out[k] = in[k] * 2.0;", "k <= len", [U('k')], [O('out','sizeof(out)',0),O('in','sizeof(in)')])
case('P1_5','count taken from input, clamped before the loop','out-of-bounds write','easy','T1',J805,{'CAP':40},
 "short buf[CAP];\nunsigned count = nondet_uint();\nif (count > CAP)\n  count = CAP;\n\nunsigned i;",
 ('for','i = 0','i != count','i++'), "buf[i] = (short)i;", "i <= count", [U('i')], [O('buf','sizeof(buf)',0)])
case('P1_6','copy counted in bytes, indexed in elements','out-of-bounds write','hard','T2',J805,{'N':32},
 "int dst[N];\nint src[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned bytes = n * sizeof(int);\nunsigned b;",
 ('for','b = 0','b != bytes','b += sizeof(int)'), "dst[b / sizeof(int)] = src[b / sizeof(int)];", "b <= bytes && b % sizeof(int) == 0",
 [U('b','4 * (__ru() % 40)')], [O('dst','sizeof(dst)',0),O('src','sizeof(src)')])
case('P1_7','struct array copy','out-of-bounds write','easy','T1',J805,{'N':24},
 "struct pair dst[N];\nstruct pair src[N];\nunsigned cnt = nondet_uint();\n__CPROVER_assume(cnt <= N);\n\nunsigned j;",
 ('for','j = 0','j != cnt','j++'), "dst[j] = src[j];", "j <= cnt", [U('j')], [O('dst','sizeof(dst)',0),O('src','sizeof(src)')],
 top="struct pair {\n  int key;\n  int val;\n};\n")

# ---------------- P2 off-by-one with the terminator (Juliet CWE-193)
J193 = "Juliet CWE-193 (CWE-121/122)"
case('P2_1','strcpy-style copy up to the terminator','off-by-one write','medium','T4',J193,{'MAXLEN':31},
 "char src[MAXLEN + 1];\nchar dst[MAXLEN + 1];\nunsigned len = nondet_uint();\n__CPROVER_assume(len <= MAXLEN);",
 ('while',"src[i] != '\\0'"), "dst[i] = src[i];\ni++;", "i <= len", [U('i')], [O('src','sizeof(src)'),O('dst','sizeof(dst)',0)],
 init="src[len] = '\\0';\n\nunsigned i = 0;", post="dst[i] = '\\0';")
case('P2_2','copy len + 1 characters (string plus terminator)','off-by-one write','easy','T1',J193,{'MAXLEN':63},
 "char src[MAXLEN + 1];\nchar dst[MAXLEN + 1];\nunsigned len = nondet_uint();\n__CPROVER_assume(len <= MAXLEN);\n\nunsigned i;",
 ('for','i = 0','i != len + 1','i++'), "dst[i] = src[i];", "i <= len + 1", [U('i')], [O('src','sizeof(src)'),O('dst','sizeof(dst)',0)])
case('P2_3','heap buffer sized len + 1','off-by-one write','easy','T1',J193,{'MAXLEN':40},
 "unsigned char src[MAXLEN + 1];\nunsigned len = nondet_uint();\n__CPROVER_assume(len <= MAXLEN);\n\nunsigned char *dst = malloc(len + 1);\nif (!dst)\n  return 0;\n\nunsigned k;",
 ('for','k = 0','k != len + 1','k++'), "dst[k] = src[k];", "k <= len + 1", [U('k')], [O('src','sizeof(src)'),O('dst','len + 1',0)], incl=['stdlib.h'])
case('P2_4','wide-string copy up to the terminator','off-by-one write','medium','T4',J193,{'MAXLEN':20},
 "wchar_t src[MAXLEN + 1];\nwchar_t dst[MAXLEN + 1];\nunsigned len = nondet_uint();\n__CPROVER_assume(len <= MAXLEN);",
 ('while',"src[i] != L'\\0'"), "dst[i] = src[i];\ni++;", "i <= len", [U('i')], [O('src','sizeof(src)'),O('dst','sizeof(dst)',0)],
 init="src[len] = L'\\0';\n\nunsigned i = 0;", post="dst[i] = L'\\0';", incl=['stddef.h'])
case('P2_5','copy, then write the terminator at dst[len]','off-by-one write','easy','T1',J193,{'MAXLEN':48},
 "char src[MAXLEN];\nchar dst[MAXLEN + 1];\nunsigned len = nondet_uint();\n__CPROVER_assume(len <= MAXLEN);\n\nunsigned i;",
 ('for','i = 0','i != len','i++'), "dst[i] = src[i];", "i <= len", [U('i')], [O('src','sizeof(src)'),O('dst','sizeof(dst)',0)], post="dst[len] = '\\0';")
case('P2_6','remaining-count copy of len + 1 characters','off-by-one write','medium','T2',J193,{'MAXLEN':32},
 "char src[MAXLEN + 1];\nchar dst[MAXLEN + 1];\nunsigned len = nondet_uint();\n__CPROVER_assume(len <= MAXLEN);\n\nunsigned k = 0;\nunsigned rem = len + 1;",
 ('while','rem > 0'), "dst[k] = src[k];\nk++;\nrem--;", "k <= len + 1 && k + rem == len + 1", [U('k'),U('rem','len + 1 - k')], [O('src','sizeof(src)'),O('dst','sizeof(dst)',0)])
case('P2_7','strcat-style append after existing text','off-by-one write','hard','T2',J193,{'CAP':64},
 "char dst[CAP];\nchar src[CAP];\nunsigned dlen = nondet_uint();\nunsigned slen = nondet_uint();\n__CPROVER_assume(dlen < CAP);\n__CPROVER_assume(slen < CAP);\n__CPROVER_assume(dlen + slen < CAP);",
 ('while',"src[i] != '\\0'"), "dst[j] = src[i];\ni++;\nj++;", "i <= slen && j == dlen + i", [U('i'),U('j','dlen + i')], [O('dst','sizeof(dst)',0),O('src','sizeof(src)')],
 init="src[slen] = '\\0';\n\nunsigned i = 0;\nunsigned j = dlen;", post="dst[j] = '\\0';")

# ---------------- P3 source length clamped to a fixed destination (Juliet CWE-806)
J806 = "Juliet CWE-806 (CWE-121/122)"
case('P3_1','source length clamped to the destination size','out-of-bounds write','easy','T1',J806,{'DST_CAP':50,'SRC_CAP':100},
 "char dst[DST_CAP];\nchar src[SRC_CAP];\nunsigned src_len = nondet_uint();\n__CPROVER_assume(src_len <= SRC_CAP);\n\nunsigned m = src_len;\nif (m > DST_CAP)\n  m = DST_CAP;\n\nunsigned i;",
 ('for','i = 0','i != m','i++'), "dst[i] = src[i];", "i <= m", [U('i')], [O('dst','sizeof(dst)',0),O('src','sizeof(src)')])
case('P3_2','clamped copy with a separate write index','out-of-bounds write','medium','T2',J806,{'DST_CAP':16,'SRC_CAP':64},
 "int dst[DST_CAP];\nint src[SRC_CAP];\nunsigned src_len = nondet_uint();\n__CPROVER_assume(src_len <= SRC_CAP);\n\nunsigned m = (src_len < DST_CAP) ? src_len : DST_CAP;\nunsigned r;\nunsigned w = 0;",
 ('for','r = 0','r < m','r++'), "dst[w] = src[r];\nw++;", "r <= m && w == r", [U('r'),U('w','r')], [O('dst','sizeof(dst)',0),O('src','sizeof(src)')])
case('P3_3','strncpy-style clamp leaving room for the terminator','off-by-one write','easy','T1',J806,{'DST_CAP':32,'SRC_CAP':128},
 "char dst[DST_CAP];\nchar src[SRC_CAP];\nunsigned src_len = nondet_uint();\n__CPROVER_assume(src_len <= SRC_CAP);\n\nunsigned m = (src_len < DST_CAP - 1) ? src_len : DST_CAP - 1;\nunsigned i;",
 ('for','i = 0','i != m','i++'), "dst[i] = src[i];", "i <= m", [U('i')], [O('dst','sizeof(dst)',0),O('src','sizeof(src)')], post="dst[m] = '\\0';")
case('P3_4','copy until terminator or destination full','out-of-bounds write','medium','T4',J806,{'DST_CAP':24,'SRC_CAP':64},
 "char dst[DST_CAP];\nchar src[SRC_CAP];\n\nunsigned i = 0;",
 ('while',"i != DST_CAP && src[i] != '\\0'"), "dst[i] = src[i];\ni++;", "i <= DST_CAP", [U('i')], [O('dst','sizeof(dst)',0),O('src','sizeof(src)')])
case('P3_5','clamped copy driven by a remaining-count','out-of-bounds write','medium','T2',J806,{'DST_CAP':20,'SRC_CAP':80},
 "short dst[DST_CAP];\nshort src[SRC_CAP];\nunsigned src_len = nondet_uint();\n__CPROVER_assume(src_len <= SRC_CAP);\n\nunsigned m = (src_len < DST_CAP) ? src_len : DST_CAP;\nunsigned i = 0;\nunsigned left = m;",
 ('while','left > 0'), "dst[i] = src[i];\ni++;\nleft--;", "i <= m && i + left == m", [U('i'),U('left','m - i')], [O('dst','sizeof(dst)',0),O('src','sizeof(src)')])
case('P3_6','clamped copy from a start offset in the source','out-of-bounds read/write','medium','T2',J806,{'DST_CAP':32,'SRC_CAP':96},
 "unsigned dst[DST_CAP];\nunsigned src[SRC_CAP];\nunsigned start = nondet_uint();\nunsigned src_len = nondet_uint();\n__CPROVER_assume(start <= SRC_CAP);\n__CPROVER_assume(src_len <= SRC_CAP - start);\n\nunsigned m = (src_len < DST_CAP) ? src_len : DST_CAP;\nunsigned i;",
 ('for','i = 0','i != m','i++'), "dst[i] = src[start + i];", "i <= m", [U('i')], [O('dst','sizeof(dst)',0),O('src','sizeof(src)')])
case('P3_7','early return when the source is too long','out-of-bounds write','easy','T1',J806,{'DST_CAP':40,'SRC_CAP':80},
 "double dst[DST_CAP];\ndouble src[SRC_CAP];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= SRC_CAP);\nif (n > DST_CAP)\n  return 0;\n\nunsigned i;",
 ('for','i = 0','i != n','i++'), "dst[i] = src[i];", "i <= n", [U('i')], [O('dst','sizeof(dst)',0),O('src','sizeof(src)')])

# ---------------- P4 over-read (Juliet CWE-126)
J126 = "Juliet CWE-126"
case('P4_1','loop bound taken from the destination length','out-of-bounds read','easy','T1',J126,{'DST_CAP':100,'SRC_CAP':100},
 "char dst[DST_CAP];\nchar src[SRC_CAP];\nunsigned dst_len = nondet_uint();\nunsigned src_len = nondet_uint();\n__CPROVER_assume(src_len <= SRC_CAP);\n__CPROVER_assume(dst_len <= DST_CAP);\n__CPROVER_assume(dst_len <= src_len);\n\nunsigned i;",
 ('for','i = 0','i != dst_len','i++'), "dst[i] = src[i];", "i <= dst_len", [U('i')], [O('dst','sizeof(dst)',0),O('src','sizeof(src)')])
case('P4_2','read index separate from the write index','out-of-bounds read','medium','T2',J126,{'IN_CAP':64,'OUT_CAP':64},
 "int in[IN_CAP];\nint out[OUT_CAP];\nunsigned have = nondet_uint();\nunsigned want = nondet_uint();\n__CPROVER_assume(have <= IN_CAP);\n__CPROVER_assume(want <= OUT_CAP);\n__CPROVER_assume(want <= have);\n\nunsigned k;\nunsigned r = 0;",
 ('for','k = 0','k < want','k++'), "out[k] = in[r];\nr++;", "k <= want && r == k", [U('k'),U('r','k')], [O('in','sizeof(in)'),O('out','sizeof(out)',0)])
case('P4_3','pairwise read of in[i] and in[i + 1]','out-of-bounds read','medium','T2',J126,{'N':64},
 "unsigned in[N];\nunsigned out[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned i;",
 ('for','i = 0','i + 1 < n','i++'), "out[i] = in[i] + in[i + 1];", "i <= n", [U('i')], [O('in','sizeof(in)'),O('out','sizeof(out)',0)])
case('P4_4','checksum over a length-limited buffer','out-of-bounds read','easy','T1',J126,{'BUF_CAP':256},
 "unsigned char buf[BUF_CAP];\nunsigned len = nondet_uint();\n__CPROVER_assume(len <= BUF_CAP);\n\nunsigned sum = 0;\nunsigned i;",
 ('for','i = 0','i != len','i++'), "sum += buf[i];", "i <= len", [U('i'),U('sum')], [O('buf','sizeof(buf)')])
case('P4_5','element-wise add bounded by the shorter input','out-of-bounds read','easy','T1',J126,{'A_CAP':30,'B_CAP':50},
 "short a[A_CAP];\nshort b[B_CAP];\nshort c[A_CAP];\nunsigned la = nondet_uint();\nunsigned lb = nondet_uint();\n__CPROVER_assume(la <= A_CAP);\n__CPROVER_assume(lb <= B_CAP);\n\nunsigned n = (la < lb) ? la : lb;\nunsigned i;",
 ('for','i = 0','i != n','i++'), "c[i] = a[i] + b[i];", "i <= n", [U('i')], [O('a','sizeof(a)'),O('b','sizeof(b)'),O('c','sizeof(c)',0)])
case('P4_6','read from a start offset with its own index','out-of-bounds read','medium','T2',J126,{'IN_CAP':128,'OUT_CAP':32},
 "char in[IN_CAP];\nchar out[OUT_CAP];\nunsigned start = nondet_uint();\nunsigned n = nondet_uint();\n__CPROVER_assume(start <= IN_CAP);\n__CPROVER_assume(n <= OUT_CAP);\n__CPROVER_assume(n <= IN_CAP - start);\n\nunsigned i;\nunsigned j = start;",
 ('for','i = 0','i < n','i++'), "out[i] = in[j];\nj++;", "i <= n && j == start + i", [U('i'),U('j','start + i')], [O('in','sizeof(in)'),O('out','sizeof(out)',0)])
case('P4_7','sliding window of width W','out-of-bounds read','medium','T2',J126,{'N':64,'W':3},
 "unsigned long in[N];\nunsigned long out[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned i;",
 ('for','i = 0','i + W <= n','i++'), "out[i] = in[i] + in[i + 1] + in[i + 2];", "i <= n", [U('i')], [O('in','sizeof(in)'),O('out','sizeof(out)',0)])

# ---------------- P5 under-read (Juliet CWE-127)
J127 = "Juliet CWE-127"
case('P5_1','read through a pointer at an offset','out-of-bounds read','easy','T2',J127,{'CAP':64},
 "char buf[CAP];\nchar out[CAP];\nunsigned off = nondet_uint();\nunsigned n = nondet_uint();\n__CPROVER_assume(off <= CAP);\n__CPROVER_assume(n <= CAP - off);\n\nconst char *s = buf + off;\nunsigned i;",
 ('for','i = 0','i != n','i++'), "out[i] = s[i];", "i <= n", [U('i')], [O('buf','sizeof(buf)'),O('out','sizeof(out)',0)])
case('P5_2','read index that starts at an offset','out-of-bounds read','medium','T2',J127,{'CAP':48},
 "int buf[CAP];\nint out[CAP];\nunsigned off = nondet_uint();\nunsigned n = nondet_uint();\n__CPROVER_assume(off <= CAP);\n__CPROVER_assume(n <= CAP - off);\n\nunsigned i;\nunsigned r = off;",
 ('for','i = 0','i < n','i++'), "out[i] = buf[r];\nr++;", "i <= n && r == off + i", [U('i'),U('r','off + i')], [O('buf','sizeof(buf)'),O('out','sizeof(out)',0)])
case('P5_3','backward read between start and end','out-of-bounds read','medium','T1',J127,{'CAP':64},
 "char buf[CAP];\nchar out[CAP];\nunsigned start = nondet_uint();\nunsigned end = nondet_uint();\n__CPROVER_assume(end <= CAP);\n__CPROVER_assume(start <= end);\n\nunsigned r = end;",
 ('while','r > start'), "r--;\nout[r - start] = buf[r];", "start <= r && r <= end", [U('r')], [O('buf','sizeof(buf)'),O('out','sizeof(out)',0)])
case('P5_4','signed offset and signed index','out-of-bounds read','medium','T2',J127,{'CAP':40},
 "short buf[CAP];\nshort out[CAP];\nint off = nondet_int();\nint n = nondet_int();\n__CPROVER_assume(off >= 0 && off <= CAP);\n__CPROVER_assume(n >= 0 && n <= CAP - off);\n\nint i;",
 ('for','i = 0','i != n','i++'), "out[i] = buf[off + i];", "0 <= i && i <= n", [I('i')], [O('buf','sizeof(buf)'),O('out','sizeof(out)',0)])
case('P5_5','skip a fixed header, read the payload','out-of-bounds read','easy','T2',J127,{'PKT_CAP':128,'HDR':8},
 "unsigned char pkt[PKT_CAP];\nunsigned char body[PKT_CAP];\nunsigned plen = nondet_uint();\n__CPROVER_assume(plen <= PKT_CAP - HDR);\n\nconst unsigned char *p = pkt + HDR;\nunsigned i;",
 ('for','i = 0','i != plen','i++'), "body[i] = p[i];", "i <= plen", [U('i')], [O('pkt','sizeof(pkt)'),O('body','sizeof(body)',0)])
case('P5_6','read at i - lag','out-of-bounds read (below 0)','medium','T1',J127,{'N':64},
 "long buf[N];\nlong out[N];\nunsigned n = nondet_uint();\nunsigned lag = nondet_uint();\n__CPROVER_assume(n <= N);\n__CPROVER_assume(lag <= n);\n\nunsigned i;",
 ('for','i = lag','i < n','i++'), "out[i] = buf[i - lag];", "lag <= i && i <= n", [U('i','lag + __ru() % 8')], [O('buf','sizeof(buf)'),O('out','sizeof(out)',0)])
case('P5_7','countdown read through an offset pointer','out-of-bounds read','medium','T1',J127,{'CAP':64},
 "char buf[CAP];\nchar out[CAP];\nunsigned off = nondet_uint();\nunsigned n = nondet_uint();\n__CPROVER_assume(off <= CAP);\n__CPROVER_assume(n <= CAP - off);\n\nconst char *s = buf + off;\nunsigned k = n;",
 ('while','k > 0'), "k--;\nout[k] = s[k];", "k <= n", [U('k')], [O('buf','sizeof(buf)'),O('out','sizeof(out)',0)])

# ---------------- P6 under-write (Juliet CWE-124)
J124 = "Juliet CWE-124"
case('P6_1','write through a pointer at an offset','out-of-bounds write','easy','T2',J124,{'CAP':64},
 "char buf[CAP];\nchar src[CAP];\nunsigned off = nondet_uint();\nunsigned n = nondet_uint();\n__CPROVER_assume(off <= CAP);\n__CPROVER_assume(n <= CAP - off);\n\nchar *d = buf + off;\nunsigned i;",
 ('for','i = 0','i != n','i++'), "d[i] = src[i];", "i <= n", [U('i')], [O('buf','sizeof(buf)',0),O('src','sizeof(src)')])
case('P6_2','write index that starts at an offset','out-of-bounds write','medium','T2',J124,{'CAP':48},
 "int buf[CAP];\nint src[CAP];\nunsigned off = nondet_uint();\nunsigned n = nondet_uint();\n__CPROVER_assume(off <= CAP);\n__CPROVER_assume(n <= CAP - off);\n\nunsigned i;\nunsigned w = off;",
 ('for','i = 0','i < n','i++'), "buf[w] = src[i];\nw++;", "i <= n && w == off + i", [U('i'),U('w','off + i')], [O('buf','sizeof(buf)',0),O('src','sizeof(src)')])
case('P6_3','shift right by one to insert at the front','out-of-bounds write','medium','T1',J124,{'CAP':32},
 "char buf[CAP];\nunsigned len = nondet_uint();\n__CPROVER_assume(len < CAP);\n\nunsigned i;",
 ('for','i = len','i > 0','i--'), "buf[i] = buf[i - 1];", "i <= len", [U('i')], [O('buf','sizeof(buf)')], post="buf[0] = 'x';")
case('P6_4','signed offset write','out-of-bounds write','medium','T2',J124,{'CAP':40},
 "short buf[CAP];\nshort src[CAP];\nint off = nondet_int();\nint n = nondet_int();\n__CPROVER_assume(off >= 0 && off <= CAP);\n__CPROVER_assume(n >= 0 && n <= CAP - off);\n\nint i;",
 ('for','i = 0','i != n','i++'), "buf[off + i] = src[i];", "0 <= i && i <= n", [I('i')], [O('buf','sizeof(buf)',0),O('src','sizeof(src)')])
case('P6_5','fill backward from an end index','out-of-bounds write (below 0)','hard','T2',J124,{'CAP':64},
 "int buf[CAP];\nint src[CAP];\nunsigned end = nondet_uint();\nunsigned n = nondet_uint();\n__CPROVER_assume(end <= CAP);\n__CPROVER_assume(n <= end);\n\nunsigned i;\nunsigned w = end;",
 ('for','i = 0','i < n','i++'), "w--;\nbuf[w] = src[i];", "i <= n && w + i == end", [U('i'),U('w','end - i')], [O('buf','sizeof(buf)',0),O('src','sizeof(src)')])
case('P6_6','write at i - lag','out-of-bounds write (below 0)','medium','T1',J124,{'N':64},
 "unsigned char in[N];\nunsigned char out[N];\nunsigned n = nondet_uint();\nunsigned lag = nondet_uint();\n__CPROVER_assume(n <= N);\n__CPROVER_assume(lag <= n);\n\nunsigned i;",
 ('for','i = lag','i < n','i++'), "out[i - lag] = in[i];", "lag <= i && i <= n", [U('i','lag + __ru() % 8')], [O('in','sizeof(in)'),O('out','sizeof(out)',0)])
case('P6_7','clear the sub-range [lo, hi)','out-of-bounds write','easy','T1',J124,{'CAP':100},
 "long buf[CAP];\nunsigned lo = nondet_uint();\nunsigned hi = nondet_uint();\n__CPROVER_assume(hi <= CAP);\n__CPROVER_assume(lo <= hi);\n\nunsigned i;",
 ('for','i = lo','i != hi','i++'), "buf[i] = 0;", "lo <= i && i <= hi", [U('i','lo + __ru() % 8')], [O('buf','sizeof(buf)',0)])

# ---------------- P7 heap allocation size (Juliet CWE-131)
J131 = "Juliet CWE-131 (CWE-122)"
case('P7_1','heap array of n ints','heap out-of-bounds write','easy','T1',J131,{'N':64},
 "unsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nint *a = malloc(n * sizeof(int));\nif (!a)\n  return 0;\n\nunsigned i;",
 ('for','i = 0','i != n','i++'), "a[i] = 0;", "i <= n", [U('i')], [O('a','n * sizeof(int)',0)], incl=['stdlib.h'])
case('P7_2','calloc then copy','heap out-of-bounds write','easy','T1',J131,{'N':48},
 "long src[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nlong *a = calloc(n, sizeof(long));\nif (!a)\n  return 0;\n\nunsigned i;",
 ('for','i = 0','i != n','i++'), "a[i] = src[i];", "i <= n", [U('i')], [O('src','sizeof(src)'),O('a','n * sizeof(long)',0)], incl=['stdlib.h'])
case('P7_3','heap destination with a separate write index','heap out-of-bounds write','medium','T2',J131,{'N':32},
 "double in[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\ndouble *out = malloc(sizeof(double) * n);\nif (!out)\n  return 0;\n\nunsigned r;\nunsigned w = 0;",
 ('for','r = 0','r < n','r++'), "out[w] = in[r];\nw++;", "r <= n && w == r", [U('r'),U('w','r')], [O('in','sizeof(in)'),O('out','n * sizeof(double)',0)], incl=['stdlib.h'])
case('P7_4','heap array of structs','heap out-of-bounds write','easy','T1',J131,{'N':32},
 "unsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nstruct rec *recs = malloc(n * sizeof(struct rec));\nif (!recs)\n  return 0;\n\nunsigned i;",
 ('for','i = 0','i != n','i++'), "recs[i] = (struct rec){ i, 0 };", "i <= n", [U('i')], [O('recs','n * sizeof(struct rec)',0)],
 incl=['stdlib.h'], top="struct rec {\n  unsigned id;\n  int val;\n};\n")
case('P7_5','heap fill driven by a remaining-count','heap out-of-bounds write','medium','T2',J131,{'N':40},
 "unsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nshort *buf = malloc(n * sizeof(short));\nif (!buf)\n  return 0;\n\nunsigned i = 0;\nunsigned left = n;",
 ('while','left > 0'), "buf[i] = 1;\ni++;\nleft--;", "i <= n && i + left == n", [U('i'),U('left','n - i')], [O('buf','n * sizeof(short)',0)], incl=['stdlib.h'])
case('P7_6','heap array with a sentinel slot at a[n]','heap out-of-bounds read','medium','T4',J131,{'N':32},
 "unsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nint *a = malloc((n + 1) * sizeof(int));\nif (!a)\n  return 0;",
 ('while','a[i] != -1'), "i++;", "i <= n", [U('i')], [O('a','(n + 1) * sizeof(int)')], init="a[n] = -1;\n\nunsigned i = 0;", incl=['stdlib.h'])
case('P7_7','copy each element twice into a 2n heap buffer','heap out-of-bounds write','medium','T2',J131,{'N':32},
 "unsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned *old = malloc(n * sizeof(unsigned));\nunsigned *nw = malloc(2 * n * sizeof(unsigned));\nif (!old || !nw)\n  return 0;\n\nunsigned i;\nunsigned k = 0;",
 ('for','i = 0','i < n','i++'), "nw[k] = old[i];\nk++;\nnw[k] = old[i];\nk++;", "i <= n && k == 2 * i", [U('i'),U('k','2 * i')], [O('old','n * sizeof(unsigned)'),O('nw','2 * n * sizeof(unsigned)',0)], incl=['stdlib.h'])

# ---------------- P8 string scans that rely on a terminator (Juliet CWE-170)
J170 = "Juliet CWE-170 (CWE-126)"
case('P8_1','strnlen with a != bound test','read past buffer','easy','T4',J170,{'CAP':64},
 "char s[CAP];\nunsigned max = nondet_uint();\n__CPROVER_assume(max <= CAP);\n\nunsigned i = 0;",
 ('while',"i != max && s[i] != '\\0'"), "i++;", "i <= max", [U('i')], [O('s','sizeof(s)')])
case('P8_2','strlen with the terminator at s[len]','read past buffer','easy','T4',J170,{'CAP':64},
 "char s[CAP];\nunsigned len = nondet_uint();\n__CPROVER_assume(len < CAP);",
 ('while',"s[k] != '\\0'"), "k++;", "k <= len", [U('k')], [O('s','sizeof(s)')], init="s[len] = '\\0';\n\nunsigned k = 0;")
case('P8_3','bound checked after the read (check order)','read past buffer','medium','T4',J170,{'CAP':64},
 "char s[CAP];\nunsigned max = nondet_uint();\n__CPROVER_assume(max < CAP);\n\nunsigned i = 0;",
 ('while',"s[i] != '\\0' && i < max"), "i++;", "i <= max", [U('i')], [O('s','sizeof(s)')])
case('P8_4','wide-string length','read past buffer','easy','T4',J170,{'CAP':32},
 "wchar_t s[CAP];\nunsigned len = nondet_uint();\n__CPROVER_assume(len < CAP);",
 ('while',"s[k] != L'\\0'"), "k++;", "k <= len", [U('k')], [O('s','sizeof(s)')], init="s[len] = L'\\0';\n\nunsigned k = 0;", incl=['stddef.h'])
case('P8_5','count spaces up to the terminator','read past buffer','medium','T4',J170,{'CAP':64},
 "char s[CAP];\nunsigned len = nondet_uint();\n__CPROVER_assume(len < CAP);",
 ('while',"s[p] != '\\0'"), "if (s[p] == ' ')\n  spaces++;\np++;", "p <= len", [U('p'),U('spaces')], [O('s','sizeof(s)')],
 init="s[len] = '\\0';\n\nunsigned p = 0;\nunsigned spaces = 0;")
case('P8_6','trim trailing spaces from the end','read below buffer','medium','T1',J170,{'CAP':64},
 "char s[CAP];\nunsigned len = nondet_uint();\n__CPROVER_assume(len <= CAP);\n\nunsigned i = len;",
 ('while',"i > 0 && s[i - 1] == ' '"), "i--;", "i <= len", [U('i')], [O('s','sizeof(s)')])
case('P8_7','scan for a newline placed at line[len]','read past buffer','easy','T4',J170,{'CAP':128},
 "unsigned char line[CAP];\nunsigned len = nondet_uint();\n__CPROVER_assume(len < CAP);",
 ('while',"line[k] != '\\n'"), "k++;", "k <= len", [U('k')], [O('line','sizeof(line)')], init="line[len] = '\\n';\n\nunsigned k = 0;")

# ---------------- P9 index taken from data, validated (Juliet CWE-129)
J129 = "Juliet CWE-129 (CWE-121/122)"
case('P9_1','histogram with a range check on the bin','out-of-bounds index','easy','T1',J129,{'N':64,'BINS':16},
 "unsigned data[N];\nunsigned hist[BINS];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned i;\nunsigned v;",
 ('for','i = 0','i != n','i++'), "v = data[i];\nif (v < BINS)\n  hist[v]++;", "i <= n", [U('i'),U('v')], [O('data','sizeof(data)'),O('hist','sizeof(hist)',0)])
case('P9_2','table lookup with the index clamped','out-of-bounds index','easy','T1',J129,{'N':48,'TBL':10},
 "unsigned codes[N];\nint table[TBL];\nint out[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned i;",
 ('for','i = 0','i != n','i++'), "unsigned idx = codes[i];\nif (idx >= TBL)\n  idx = TBL - 1;\nout[i] = table[idx];", "i <= n", [U('i')],
 [O('codes','sizeof(codes)'),O('table','sizeof(table)'),O('out','sizeof(out)',0)])
case('P9_3','signed index checked on both sides','out-of-bounds index','easy','T1',J129,{'N':40,'CAP':20},
 "int keys[N];\nchar seen[CAP];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned i;\nint idx;",
 ('for','i = 0','i != n','i++'), "idx = keys[i];\nif (idx >= 0 && idx < CAP)\n  seen[idx] = 1;", "i <= n", [U('i'),I('idx')], [O('keys','sizeof(keys)'),O('seen','sizeof(seen)',0)])
case('P9_4','ring slot from a modulo, remaining-count loop','out-of-bounds index','medium','T2',J129,{'SLOTS':8,'N':64},
 "int ring[SLOTS];\nint data[N];\nunsigned base = nondet_uint();\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned i = 0;\nunsigned left = n;",
 ('while','left > 0'), "ring[(base + i) % SLOTS] = data[i];\ni++;\nleft--;", "i <= n && i + left == n", [U('i'),U('left','n - i')], [O('ring','sizeof(ring)',0),O('data','sizeof(data)')])
case('P9_5','computed index checked before the write','out-of-bounds index','easy','T1',J129,{'N':32,'OUT':64},
 "int in[N];\nint out[OUT];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned i;\nint x;\nunsigned j;",
 ('for','i = 0','i != n','i++'), "x = in[i];\nj = i * 3;\nif (j < OUT)\n  out[j] = x;", "i <= n", [U('i'),I('x'),U('j')], [O('in','sizeof(in)'),O('out','sizeof(out)',0)])
case('P9_6','bounded writer that drops items when full','out-of-bounds index','medium','T1',J129,{'N':64,'CAP':16},
 "int in[N];\nint out[CAP];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned i;\nunsigned w = 0;",
 ('for','i = 0','i != n','i++'), "if (in[i] > 0 && w < CAP) {\n  out[w] = in[i];\n  w++;\n}", "i <= n", [U('i'),U('w')], [O('in','sizeof(in)'),O('out','sizeof(out)',0)])
case('P9_7','bucket index from a bit mask','out-of-bounds index','easy','T1',J129,{'N':64,'BUCKETS':8},
 "unsigned keys[N];\nunsigned cnt[BUCKETS];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned i;",
 ('for','i = 0','i != n','i++'), "cnt[keys[i] & (BUCKETS - 1)]++;", "i <= n", [U('i')], [O('keys','sizeof(keys)'),O('cnt','sizeof(cnt)',0)])

# ---------------- X1 strided / unrolled (SV-COMP array-examples standard_two_index_*)
SVC = "SV-COMP-style"
case('X1_1','unrolled by 2: i + 2 <= n','partial-chunk overflow','medium','T2',SVC,{'N':64},
 "int a[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned i;",
 ('for','i = 0','i + 2 <= n','i += 2'), "a[i] = 0;\na[i + 1] = 0;", "i <= n", [U('i')], [O('a','sizeof(a)',0)])
case('X1_2','copy in chunks of 3','partial-chunk overflow','medium','T2',SVC,{'N':60},
 "char dst[N];\nchar src[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned i;",
 ('for','i = 0','i + 3 <= n','i += 3'), "dst[i] = src[i];\ndst[i + 1] = src[i + 1];\ndst[i + 2] = src[i + 2];", "i <= n", [U('i')],
 [O('dst','sizeof(dst)',0),O('src','sizeof(src)')])
case('X1_3','step 2 over an even length, writes a[i + 1]','partial-chunk overflow','hard','T2',SVC,{'N':64},
 "int a[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n__CPROVER_assume(n % 2 == 0);\n\nunsigned i;",
 ('for','i = 0','i < n','i += 2'), "a[i] = 1;\na[i + 1] = 2;", "i <= n && i % 2 == 0", [U('i')], [O('a','sizeof(a)',0)])
case('X1_4','every S-th element gathered into b[j]','stride index overflow','hard','T2',SVC,{'S':3,'BCAP':16,'N':48},
 "int a[N];\nint b[BCAP];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned i;\nunsigned j = 0;",
 ('for','i = 0','i < n','i += S'), "b[j] = a[i];\nj++;", "j <= BCAP && i == S * j", [U('i','3 * j'),U('j')], [O('a','sizeof(a)'),O('b','sizeof(b)',0)])
case('X1_5','unrolled by 8','partial-chunk overflow','medium','T2',SVC,{'N':80},
 "short a[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned i;",
 ('for','i = 0','i + 8 <= n','i += 8'), "a[i] = 0;\na[i + 1] = 0;\na[i + 2] = 0;\na[i + 3] = 0;\na[i + 4] = 0;\na[i + 5] = 0;\na[i + 6] = 0;\na[i + 7] = 0;", "i <= n", [U('i')], [O('a','sizeof(a)',0)])
case('X1_6','interleaved RGB to gray (stride 3 read index)','stride index overflow','medium','T2',SVC,{'PIX':32},
 "unsigned char rgb[3 * PIX];\nunsigned char gray[PIX];\nunsigned npix = nondet_uint();\n__CPROVER_assume(npix <= PIX);\n\nunsigned p;\nunsigned o = 0;",
 ('for','p = 0','p < npix','p++'), "gray[p] = rgb[o];\no += 3;", "p <= npix && o == 3 * p", [U('p'),U('o','3 * p')], [O('rgb','sizeof(rgb)'),O('gray','sizeof(gray)',0)])
case('X1_7','variable step, first and last element of each chunk','partial-chunk overflow','medium','T2',SVC,{'N':64},
 "int a[N];\nunsigned n = nondet_uint();\nunsigned step = nondet_uint();\n__CPROVER_assume(n <= N);\n__CPROVER_assume(step >= 1 && step <= 8);\n\nunsigned i;",
 ('for','i = 0','i + step <= n','i += step'), "a[i] = 0;\na[i + step - 1] = 1;", "i <= n", [U('i')], [O('a','sizeof(a)',0)])

# ---------------- X2 reverse
case('X2_1','reverse copy: i counts down, j counts up','unsigned underflow','medium','T2',SVC,{'N':64},
 "int src[N];\nint dst[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned i = n;\nunsigned j = 0;",
 ('while','i > 0'), "i--;\ndst[j] = src[i];\nj++;", "i <= n && i + j == n", [U('i'),U('j','n - i')], [O('src','sizeof(src)'),O('dst','sizeof(dst)',0)])
case('X2_2','for loop from n down to 1, writes a[i - 1]','unsigned underflow','easy','T1',SVC,{'N':64},
 "long a[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned i;",
 ('for','i = n','i > 0','i--'), "a[i - 1] = 0;", "i <= n", [U('i')], [O('a','sizeof(a)',0)])
case('X2_3','signed index from n - 1 down to 0','out-of-bounds write','medium','T1',SVC,{'N':64},
 "int a[N];\nint n = nondet_int();\n__CPROVER_assume(n >= 0 && n <= N);\n\nint i;",
 ('for','i = n - 1','i >= 0','i--'), "a[i] = 0;", "i < n", [I('i')], [O('a','sizeof(a)',0)])
case('X2_4','pointer walks backward from buf + n','pointer before start','medium','T3',SVC,{'CAP':64},
 "char buf[CAP];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= CAP);\n\nchar *p = buf + n;",
 ('while','p != buf'), "p--;\n*p = 0;", f"{SO('p','buf')} && {OFF('p')} >= 0 && {OFF('p')} <= n", [P('p','buf','sizeof(buf)')], [O('buf','sizeof(buf)',0)])
case('X2_5','reverse into out[len - k]','unsigned underflow','medium','T1',SVC,{'CAP':64},
 "char in[CAP];\nchar out[CAP];\nunsigned len = nondet_uint();\n__CPROVER_assume(len <= CAP);\n\nunsigned k = len;",
 ('while','k > 0'), "out[len - k] = in[k - 1];\nk--;", "k <= len", [U('k')], [O('in','sizeof(in)'),O('out','sizeof(out)',0)])
case('X2_6','backward accumulate a[i - 1] += a[i]','out-of-bounds read/write','medium','T1',SVC,{'N':64},
 "unsigned a[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n >= 1 && n <= N);\n\nunsigned i;",
 ('for','i = n - 1','i > 0','i--'), "a[i - 1] += a[i];", "i < n", [U('i')], [O('a','sizeof(a)')])
case('X2_7','count down by 2, writes a[i] and a[i + 1]','unsigned underflow','medium','T2',SVC,{'N':64},
 "short a[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned i = n;",
 ('while','i >= 2'), "i -= 2;\na[i] = 0;\na[i + 1] = 0;", "i <= n", [U('i')], [O('a','sizeof(a)',0)])

# ---------------- X3 two indexes
case('X3_1','remove adjacent duplicates','write index outruns buffer','medium','T5',SVC,{'N':64},
 "int a[N];\nint b[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned i;\nunsigned j = 0;",
 ('for','i = 0','i < n','i++'), "if (i == 0 || a[i] != a[i - 1]) {\n  b[j] = a[i];\n  j++;\n}", "i <= n && j <= i", [U('i'),U('j','i - __ru() % 3')], [O('a','sizeof(a)'),O('b','sizeof(b)',0)])
case('X3_2','merge two inputs into one output','output index overflow','hard','T5',SVC,{'NA':16,'NB':16},
 "int a[NA];\nint b[NB];\nint out[NA + NB];\nunsigned na = nondet_uint();\nunsigned nb = nondet_uint();\n__CPROVER_assume(na <= NA);\n__CPROVER_assume(nb <= NB);\n\nunsigned i = 0;\nunsigned j = 0;\nunsigned k = 0;",
 ('while','i < na && j < nb'), "if (a[i] <= b[j]) {\n  out[k] = a[i];\n  i++;\n} else {\n  out[k] = b[j];\n  j++;\n}\nk++;", "i <= na && j <= nb && k == i + j",
 [U('i'),U('j'),U('k','i + j')], [O('a','sizeof(a)'),O('b','sizeof(b)'),O('out','sizeof(out)',0)])
case('X3_3','reverse in place by swapping from both ends','index crosses past end','medium','T5',SVC,{'N':64},
 "int a[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned i = 0;\nunsigned j = n;",
 ('while','i < j'), "j--;\nint t = a[i];\na[i] = a[j];\na[j] = t;\ni++;", "i <= j + 1 && j <= n", [U('i'),U('j')], [O('a','sizeof(a)')])
case('X3_4','interleave two arrays into out[k]','output index overflow','medium','T2',SVC,{'N':32},
 "short a[N];\nshort b[N];\nshort out[2 * N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned i;\nunsigned k = 0;",
 ('for','i = 0','i < n','i++'), "out[k] = a[i];\nk++;\nout[k] = b[i];\nk++;", "i <= n && k == 2 * i", [U('i'),U('k','2 * i')], [O('a','sizeof(a)'),O('b','sizeof(b)'),O('out','sizeof(out)',0)])
case('X3_5','partition into even and odd outputs','write index outruns buffer','hard','T5',SVC,{'N':48},
 "int in[N];\nint even[N];\nint odd[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nunsigned i;\nunsigned e = 0;\nunsigned o = 0;",
 ('for','i = 0','i < n','i++'), "if (in[i] % 2 == 0) {\n  even[e] = in[i];\n  e++;\n} else {\n  odd[o] = in[i];\n  o++;\n}",
 "i <= n && e <= i && o <= i && e + o == i", [U('i'),U('e','__ru() % 20'),U('o','i - e')], [O('in','sizeof(in)'),O('even','sizeof(even)',0),O('odd','sizeof(odd)',0)])
case('X3_6','escape quotes (output can grow to 2x)','write index outruns buffer','hard','T5',SVC,{'CAP':32},
 "char src[CAP];\nchar dst[2 * CAP];\nunsigned len = nondet_uint();\n__CPROVER_assume(len <= CAP);\n\nunsigned r;\nunsigned w = 0;",
 ('for','r = 0','r < len','r++'), "if (src[r] == '\"') {\n  dst[w] = '\\\\';\n  w++;\n}\ndst[w] = src[r];\nw++;", "r <= len && w <= 2 * r",
 [U('r'),U('w','r + __ru() % 4')], [O('src','sizeof(src)'),O('dst','sizeof(dst)',0)])
case('X3_7','palindrome check with lo/hi indexes','index crosses past end','medium','T5',SVC,{'CAP':64},
 "char s[CAP];\nunsigned len = nondet_uint();\n__CPROVER_assume(len >= 1 && len <= CAP);\n\nunsigned lo = 0;\nunsigned hi = len - 1;\nint ok = 1;",
 ('while','lo < hi'), "if (s[lo] != s[hi])\n  ok = 0;\nlo++;\nhi--;", "hi < len && lo <= hi + 1", [U('lo'),U('hi'),I('ok')], [O('s','sizeof(s)')])

# ---------------- X4 2D / flattened index
case('X4_1','walk one column of a row-major matrix','flattened index overflow','easy','T1',SVC,{'ROWS':8,'COLS':8},
 "int m[ROWS * COLS];\nunsigned rows = nondet_uint();\nunsigned col = nondet_uint();\n__CPROVER_assume(rows <= ROWS);\n__CPROVER_assume(col < COLS);\n\nunsigned r;",
 ('for','r = 0','r != rows','r++'), "m[r * COLS + col] = 0;", "r <= rows", [U('r')], [O('m','sizeof(m)',0)])
case('X4_2','row pointer advanced by COLS each step','flattened index overflow','medium','T2',SVC,{'ROWS':8,'COLS':8},
 "int m[ROWS * COLS];\nunsigned rows = nondet_uint();\nunsigned col = nondet_uint();\n__CPROVER_assume(rows <= ROWS);\n__CPROVER_assume(col < COLS);\n\nint *row = m;\nunsigned r;",
 ('for','r = 0','r < rows','r++'), "row[col] = 1;\nrow += COLS;", "r <= rows && row == m + r * COLS", [U('r'),P('row','m','sizeof(m)','m + r * COLS')], [O('m','sizeof(m)',0)])
case('X4_3','diagonal of a square matrix','flattened index overflow','medium','T2',SVC,{'DIM':8},
 "double m[DIM * DIM];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= DIM);\n\nunsigned i;\nunsigned d = 0;",
 ('for','i = 0','i < n','i++'), "m[d] = 1.0;\nd += DIM + 1;", "i <= n && d == i * (DIM + 1)", [U('i'),U('d','i * 9')], [O('m','sizeof(m)',0)])
case('X4_4','row and column counters over rows * COLS','flattened index overflow','hard','T5',SVC,{'ROWS':6,'COLS':10},
 "short img[ROWS * COLS];\nunsigned rows = nondet_uint();\n__CPROVER_assume(rows <= ROWS);\n\nunsigned total = rows * COLS;\nunsigned r = 0;\nunsigned c = 0;\nunsigned k;",
 ('for','k = 0','k < total','k++'), "img[r * COLS + c] = 0;\nc++;\nif (c == COLS) {\n  c = 0;\n  r++;\n}", "k <= total && c < COLS && r * COLS + c == k",
 [U('k'),U('c','__ru() % 10'),U('r','(k - c) / 10')], [O('img','sizeof(img)',0)])
case('X4_5','transpose while walking the source linearly','flattened index overflow','hard','T5',SVC,{'R':4,'C':6},
 "int src[R * C];\nint dst[C * R];\nunsigned rows = nondet_uint();\n__CPROVER_assume(rows <= R);\n\nunsigned total = rows * C;\nunsigned r = 0;\nunsigned c = 0;\nunsigned k;",
 ('for','k = 0','k < total','k++'), "dst[c * R + r] = src[k];\nc++;\nif (c == C) {\n  c = 0;\n  r++;\n}", "k <= total && c < C && r <= rows && r * C + c == k",
 [U('k'),U('c','__ru() % 6'),U('r','(k - c) / 6')], [O('src','sizeof(src)'),O('dst','sizeof(dst)',0)])
case('X4_6','sum one row starting at base = r0 * COLS','flattened index overflow','easy','T2',SVC,{'ROWS':8,'COLS':16},
 "unsigned m[ROWS * COLS];\nunsigned r0 = nondet_uint();\nunsigned cols = nondet_uint();\n__CPROVER_assume(r0 < ROWS);\n__CPROVER_assume(cols <= COLS);\n\nunsigned base = r0 * COLS;\nunsigned long s = 0;\nunsigned c;",
 ('for','c = 0','c != cols','c++'), "s += m[base + c];", "c <= cols", [U('c'),U('s')], [O('m','sizeof(m)')])
case('X4_7','walk a column bottom-up','unsigned underflow','medium','T1',SVC,{'ROWS':12,'COLS':5},
 "long m[ROWS * COLS];\nunsigned rows = nondet_uint();\nunsigned col = nondet_uint();\n__CPROVER_assume(rows <= ROWS);\n__CPROVER_assume(col < COLS);\n\nunsigned r = rows;",
 ('while','r > 0'), "r--;\nm[r * COLS + col] = 0;", "r <= rows", [U('r')], [O('m','sizeof(m)',0)])

# ---------------- X5 early exit / search
case('X5_1','sentinel search (key stored at a[n])','read past buffer','medium','T4',SVC,{'CAP':64},
 "int a[CAP];\nunsigned n = nondet_uint();\n__CPROVER_assume(n < CAP);\nint key = nondet_int();",
 ('while','a[i] != key'), "i++;", "i <= n", [U('i')], [O('a','sizeof(a)')], init="a[n] = key;\n\nunsigned i = 0;")
case('X5_2','linear search with break','read past buffer','easy','T1',SVC,{'N':64},
 "int a[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\nint key = nondet_int();\n\nunsigned i = 0;",
 ('while','i != n'), "if (a[i] == key)\n  break;\ni++;", "i <= n", [U('i')], [O('a','sizeof(a)')])
case('X5_3','search from the end, reads a[i - 1]','unsigned underflow','medium','T1',SVC,{'N':64},
 "int a[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\nint key = nondet_int();\n\nunsigned i = n;",
 ('while','i > 0'), "if (a[i - 1] == key)\n  break;\ni--;", "i <= n", [U('i')], [O('a','sizeof(a)')])
case('X5_4','key/value lookup that stops when found','read past buffer','easy','T1',SVC,{'N':48},
 "unsigned keys[N];\nint vals[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\nunsigned want = nondet_uint();\n\nint found = 0;\nint val = 0;\nunsigned i;",
 ('for','i = 0','i != n && !found','i++'), "if (keys[i] == want) {\n  found = 1;\n  val = vals[i];\n}", "i <= n", [U('i'),I('found'),I('val')], [O('keys','sizeof(keys)'),O('vals','sizeof(vals)')])
case('X5_5','memchr-style pointer scan','pointer past end','medium','T3',SVC,{'CAP':64},
 "char buf[CAP];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= CAP);\nchar c = 'x';\n\nconst char *p = buf;\nconst char *end = buf + n;",
 ('while','p != end && *p != c'), "p++;", f"{SO('p','buf')} && {OFF('p')} >= 0 && {OFF('p')} <= n", [P('p','buf','sizeof(buf)')], [O('buf','sizeof(buf)')])
case('X5_6','strchr-style scan (stops at char or terminator)','read past buffer','medium','T4',SVC,{'CAP':64},
 "char s[CAP];\nunsigned len = nondet_uint();\n__CPROVER_assume(len < CAP);\nchar c = ':';",
 ('while',"s[i] != c && s[i] != '\\0'"), "i++;", "i <= len", [U('i')], [O('s','sizeof(s)')], init="s[len] = '\\0';\n\nunsigned i = 0;")
case('X5_7','find the first value above a limit','read past buffer','easy','T1',SVC,{'N':40},
 "double v[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\ndouble limit = 100.0;\n\nunsigned pos = N;\nunsigned i;",
 ('for','i = 0','i != n','i++'), "if (v[i] > limit) {\n  pos = i;\n  break;\n}", "i <= n", [U('i'),U('pos')], [O('v','sizeof(v)')])

# ---------------- X6 pointer increment
case('X6_1','int pointer fill to an end pointer','pointer past end / misaligned','hard','T3',SVC,{'N':64},
 "int a[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nint *p = a;",
 ('while','p != a + n'), "*p = 7;\np++;", f"{SO('p','a')} && {OFF('p')} >= 0 && {OFF('p')} <= n * sizeof(int) && {OFF('p')} % sizeof(int) == 0",
 [P('p','a','sizeof(a)','a + __ru() % 70')], [O('a','sizeof(a)',0)])
case('X6_2','memcpy-style copy with two pointers','pointer past end','hard','T3',SVC,{'CAP':64},
 "char dst[CAP];\nchar src[CAP];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= CAP);\n\nchar *d = dst;\nconst char *s = src;",
 ('while','s != src + n'), "*d = *s;\nd++;\ns++;",
 f"{SO('s','src')} && {SO('d','dst')} && {OFF('s')} >= 0 && {OFF('s')} <= n && {OFF('d')} == {OFF('s')}",
 [P('s','src','sizeof(src)'),P('d','dst','sizeof(dst)','dst + (s - src)')], [O('dst','sizeof(dst)',0),O('src','sizeof(src)')])
case('X6_3','pointer advanced while a counter runs down','pointer past end','hard','T3',SVC,{'CAP':64},
 "unsigned char buf[CAP];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= CAP);\n\nunsigned char *p = buf;\nunsigned left = n;",
 ('while','left > 0'), "*p = 0;\np++;\nleft--;", f"{SO('p','buf')} && {OFF('p')} >= 0 && {OFF('p')} <= n && {OFF('p')} + left == n",
 [P('p','buf','sizeof(buf)'),U('left','n - (unsigned)(p - buf)')], [O('buf','sizeof(buf)',0)])
case('X6_4','strlen with a pointer','read past buffer','medium','T3',SVC,{'CAP':64},
 "char s[CAP];\nunsigned len = nondet_uint();\n__CPROVER_assume(len < CAP);",
 ('while',"*p != '\\0'"), "p++;", f"{SO('p','s')} && {OFF('p')} >= 0 && {OFF('p')} <= len", [P('p','s','sizeof(s)')], [O('s','sizeof(s)')],
 init="s[len] = '\\0';\n\nconst char *p = s;")
case('X6_5','struct pointer walk','pointer past end / misaligned','hard','T3',SVC,{'N':32},
 "struct item items[N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nstruct item *it = items;",
 ('while','it != items + n'), "*it = (struct item){ 0, 1 };\nit++;",
 f"{SO('it','items')} && {OFF('it')} >= 0 && {OFF('it')} <= n * sizeof(struct item) && {OFF('it')} % sizeof(struct item) == 0",
 [P('it','items','sizeof(items)','items + __ru() % 36')], [O('items','sizeof(items)',0)], top="struct item {\n  int x;\n  int y;\n};\n")
case('X6_6','pointer stepping by 2 elements','partial-chunk overflow','hard','T3',SVC,{'N':32},
 "short a[2 * N];\nunsigned n = nondet_uint();\n__CPROVER_assume(n <= N);\n\nshort *p = a;",
 ('while','p != a + 2 * n'), "p[0] = 1;\np[1] = 2;\np += 2;",
 f"{SO('p','a')} && {OFF('p')} >= 0 && {OFF('p')} <= 2 * n * sizeof(short) && {OFF('p')} % (2 * sizeof(short)) == 0",
 [P('p','a','sizeof(a)','a + 2 * (__ru() % 36)')], [O('a','sizeof(a)',0)])
case('X6_7','pointer that moves in step with a counter','pointer past end','medium','T2',SVC,{'CAP':64},
 "char buf[CAP];\nunsigned off = nondet_uint();\nunsigned n = nondet_uint();\n__CPROVER_assume(off <= CAP);\n__CPROVER_assume(n <= CAP - off);\n\nchar *p = buf + off;\nunsigned i;",
 ('for','i = 0','i < n','i++'), "*p = 'a';\np++;", "i <= n && p == buf + off + i", [U('i'),P('p','buf','sizeof(buf)','buf + off + i')], [O('buf','sizeof(buf)',0)])
