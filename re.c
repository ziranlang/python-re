#include "py_common.h"
#include <zx.h>

#define RE_IGNORECASE 2
#define RE_MULTILINE 8
#define RE_DOTALL 16
#define RE_VERBOSE 64
#define RE_ASCII 256
#define RE_MAX_GROUPS 32
#define RE_MAX_NODES 2048
#define RE_MAX_STEPS 200000

typedef enum {
  NODE_EMPTY = 0,
  NODE_LITERAL,
  NODE_ANY,
  NODE_CLASS,
  NODE_ANCHOR_BOL,
  NODE_ANCHOR_EOL,
  NODE_ANCHOR_BOS,
  NODE_ANCHOR_EOS,
  NODE_WORD_BOUNDARY,
  NODE_NON_WORD_BOUNDARY,
  NODE_GROUP_START,
  NODE_GROUP_END,
  NODE_BACKREF,
  NODE_SPLIT,
  NODE_JMP,
  NODE_MATCH
} ReOp;

typedef struct {
  uint32_t bitmap[8];
  int negated;
} ReClass;

typedef struct {
  ReOp op;
  int ch;
  int cls_index;
  int group;
  int out;
  int out1;
} ReNode;

typedef struct {
  ReNode nodes[RE_MAX_NODES];
  int node_count;
  ReClass classes[128];
  int class_count;
  int group_count;
  char *group_names[RE_MAX_GROUPS];
  int flags;
  char *pattern;
  size_t pat_len;
} ReProg;

typedef struct {
  int start[RE_MAX_GROUPS];
  int end[RE_MAX_GROUPS];
  int steps, last;
} ReState;

static int ascii_lower(int c) {
  return (c >= 'A' && c <= 'Z') ? c + 32 : c;
}

static int is_word_char(int c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
         c == '_';
}

static int is_space_char(int c) {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

static int is_digit_char(int c) {
  return c >= '0' && c <= '9';
}

static void cls_set(ReClass *c, int byte) {
  if (byte >= 0 && byte < 256) {
    c->bitmap[byte >> 5] |= (1u << (byte & 31));
  }
}

static int cls_test(const ReClass *c, int byte, int icase) {
  if (byte < 0 || byte >= 256) {
    return 0;
  }
  int hit = (int)((c->bitmap[byte >> 5] >> (byte & 31)) & 1u);
  if (!hit && icase) {
    int lo = ascii_lower(byte);
    int hi = (byte >= 'a' && byte <= 'z') ? byte - 32 : byte;
    hit = (int)(((c->bitmap[lo >> 5] >> (lo & 31)) & 1u) ||
                ((c->bitmap[hi >> 5] >> (hi & 31)) & 1u));
  }
  return c->negated ? !hit : hit;
}

static void cls_add_escape(ReClass *c, int code) {
  for (int b = 0; b < 256; b++) {
    int match = 0;
    if (code == 'd') {
      match = is_digit_char(b);
    } else if (code == 'D') {
      match = !is_digit_char(b);
    } else if (code == 'w') {
      match = is_word_char(b);
    } else if (code == 'W') {
      match = !is_word_char(b);
    } else if (code == 's') {
      match = is_space_char(b);
    } else if (code == 'S') {
      match = !is_space_char(b);
    }
    if (match) {
      cls_set(c, b);
    }
  }
}

static int emit_node(ReProg *p, ReOp op) {
  if (p->node_count >= RE_MAX_NODES) {
    py_throw("PatternError", "regex pattern too complex");
  }
  int idx = p->node_count++;
  memset(&p->nodes[idx], 0, sizeof(ReNode));
  p->nodes[idx].op = op;
  p->nodes[idx].out = -1;
  p->nodes[idx].out1 = -1;
  return idx;
}

typedef struct {
  int start;
  int end;
} Frag;

typedef struct {
  ReProg *prog;
  const char *pat;
  size_t len;
  size_t pos;
} ReParser;

static void skip_verbose(ReParser *rp) {
  if (!(rp->prog->flags & RE_VERBOSE)) {
    return;
  }
  while (rp->pos < rp->len) {
    char c = rp->pat[rp->pos];
    if (is_space_char((unsigned char)c)) {
      rp->pos++;
    } else if (c == '#') {
      while (rp->pos < rp->len && rp->pat[rp->pos] != '\n') {
        rp->pos++;
      }
    } else {
      break;
    }
  }
}

static Frag parse_alt(ReParser *rp);

static int parse_escape_char(ReParser *rp) {
  if (rp->pos >= rp->len) {
    py_throw("PatternError", "bad escape (end of pattern)");
  }
  unsigned char c = (unsigned char)rp->pat[rp->pos++];
  switch (c) {
  case 'n':
    return '\n';
  case 'r':
    return '\r';
  case 't':
    return '\t';
  case 'f':
    return '\f';
  case 'v':
    return '\v';
  case 'a':
    return '\a';
  case 'x': {
    if (rp->pos + 2 > rp->len) {
      py_throw("PatternError", "incomplete \\x escape");
    }
    char hex[3] = {rp->pat[rp->pos], rp->pat[rp->pos + 1], 0};
    rp->pos += 2;
    return (int)strtol(hex, NULL, 16);
  }
  default:
    return c;
  }
}

static int parse_class(ReParser *rp) {
  if (rp->prog->class_count >= 128) {
    py_throw("PatternError", "too many character classes");
  }
  int idx = rp->prog->class_count++;
  ReClass *c = &rp->prog->classes[idx];
  memset(c, 0, sizeof(*c));
  if (rp->pos < rp->len && rp->pat[rp->pos] == '^') {
    c->negated = 1;
    rp->pos++;
  }
  int first = 1;
  while (rp->pos < rp->len) {
    unsigned char ch = (unsigned char)rp->pat[rp->pos];
    if (ch == ']' && !first) {
      rp->pos++;
      return idx;
    }
    first = 0;
    rp->pos++;
    int val = ch;
    if (ch == '\\') {
      if (rp->pos >= rp->len) {
        py_throw("PatternError", "bad escape in character class");
      }
      unsigned char esc = (unsigned char)rp->pat[rp->pos];
      if (esc == 'd' || esc == 'D' || esc == 'w' || esc == 'W' || esc == 's' ||
          esc == 'S') {
        rp->pos++;
        cls_add_escape(c, esc);
        continue;
      }
      val = parse_escape_char(rp);
    }
    if (rp->pos + 1 < rp->len && rp->pat[rp->pos] == '-' &&
        rp->pat[rp->pos + 1] != ']') {
      rp->pos++;
      int end = (unsigned char)rp->pat[rp->pos++];
      if (end == '\\') {
        end = parse_escape_char(rp);
      }
      if (end < val) {
        py_throw("PatternError", "bad character range");
      }
      for (int b = val; b <= end; b++) {
        cls_set(c, b);
      }
    } else {
      cls_set(c, val);
    }
  }
  py_throw("PatternError", "unterminated character set");
}

static int parse_int_digits(ReParser *rp, int *out) {
  size_t start = rp->pos;
  int v = 0;
  while (rp->pos < rp->len && is_digit_char((unsigned char)rp->pat[rp->pos])) {
    v = v * 10 + (rp->pat[rp->pos++] - '0');
  }
  if (rp->pos == start) {
    return 0;
  }
  *out = v;
  return 1;
}

static Frag clone_frag(ReProg *p, Frag f, int *remap, int depth) {
  if (depth > 64) {
    py_throw("PatternError", "repetition too deep");
  }
  int base = p->node_count;
  /* Simple fragment duplication for bounded {m,n} counts via re-parsing is
   * handled directly by saving parser offsets! */
  (void)f;
  (void)remap;
  return (Frag){base, base};
}

static Frag parse_atom(ReParser *rp) {
  skip_verbose(rp);
  if (rp->pos >= rp->len) {
    int n = emit_node(rp->prog, NODE_EMPTY);
    return (Frag){n, n};
  }
  unsigned char ch = (unsigned char)rp->pat[rp->pos++];
  if (ch == '.') {
    int n = emit_node(rp->prog, NODE_ANY);
    return (Frag){n, n};
  }
  if (ch == '^') {
    int n = emit_node(rp->prog, NODE_ANCHOR_BOL);
    return (Frag){n, n};
  }
  if (ch == '$') {
    int n = emit_node(rp->prog, NODE_ANCHOR_EOL);
    return (Frag){n, n};
  }
  if (ch == '[') {
    int cls = parse_class(rp);
    int n = emit_node(rp->prog, NODE_CLASS);
    rp->prog->nodes[n].cls_index = cls;
    return (Frag){n, n};
  }
  if (ch == '\\') {
    if (rp->pos >= rp->len) {
      py_throw("PatternError", "bad escape (end of pattern)");
    }
    unsigned char esc = (unsigned char)rp->pat[rp->pos];
    if (esc == 'A') {
      rp->pos++;
      int n = emit_node(rp->prog, NODE_ANCHOR_BOS);
      return (Frag){n, n};
    }
    if (esc == 'Z') {
      rp->pos++;
      int n = emit_node(rp->prog, NODE_ANCHOR_EOS);
      return (Frag){n, n};
    }
    if (esc == 'b') {
      rp->pos++;
      int n = emit_node(rp->prog, NODE_WORD_BOUNDARY);
      return (Frag){n, n};
    }
    if (esc == 'B') {
      rp->pos++;
      int n = emit_node(rp->prog, NODE_NON_WORD_BOUNDARY);
      return (Frag){n, n};
    }
    if (esc == 'd' || esc == 'D' || esc == 'w' || esc == 'W' || esc == 's' ||
        esc == 'S') {
      rp->pos++;
      if (rp->prog->class_count >= 128) {
        py_throw("PatternError", "too many character classes");
      }
      int idx = rp->prog->class_count++;
      memset(&rp->prog->classes[idx], 0, sizeof(ReClass));
      cls_add_escape(&rp->prog->classes[idx], esc);
      int n = emit_node(rp->prog, NODE_CLASS);
      rp->prog->nodes[n].cls_index = idx;
      return (Frag){n, n};
    }
    if (esc >= '1' && esc <= '9') {
      rp->pos++;
      int n = emit_node(rp->prog, NODE_BACKREF);
      rp->prog->nodes[n].group = esc - '0';
      return (Frag){n, n};
    }
    int lit = parse_escape_char(rp);
    int n = emit_node(rp->prog, NODE_LITERAL);
    rp->prog->nodes[n].ch = lit;
    return (Frag){n, n};
  }
  if (ch == '(') {
    int capturing = 1;
    int grp = 0;
    if (rp->pos < rp->len && rp->pat[rp->pos] == '?') {
      rp->pos++;
      if (rp->pos < rp->len && rp->pat[rp->pos] == ':') {
        rp->pos++;
        capturing = 0;
      } else if (rp->pos + 1 < rp->len && rp->pat[rp->pos] == 'P' &&
                 rp->pat[rp->pos + 1] == '<') {
        rp->pos += 2;
        size_t ns = rp->pos;
        while (rp->pos < rp->len && rp->pat[rp->pos] != '>') {
          rp->pos++;
        }
        if (rp->pos >= rp->len) {
          py_throw("PatternError", "unterminated group name");
        }
        size_t nlen = rp->pos - ns;
        rp->pos++;
        grp = ++rp->prog->group_count;
        if (grp >= RE_MAX_GROUPS) {
          py_throw("PatternError", "too many capturing groups");
        }
        rp->prog->group_names[grp] = (char *)malloc(nlen + 1);
        memcpy(rp->prog->group_names[grp], rp->pat + ns, nlen);
        rp->prog->group_names[grp][nlen] = 0;
      } else if (rp->pos < rp->len && rp->pat[rp->pos] == '#') {
        while (rp->pos < rp->len && rp->pat[rp->pos] != ')') {
          rp->pos++;
        }
        if (rp->pos < rp->len) {
          rp->pos++;
        }
        int n = emit_node(rp->prog, NODE_EMPTY);
        return (Frag){n, n};
      } else {
        py_throw("PatternError", "unsupported group extension");
      }
    } else {
      grp = ++rp->prog->group_count;
      if (grp >= RE_MAX_GROUPS) {
        py_throw("PatternError", "too many capturing groups");
      }
    }
    Frag inner = parse_alt(rp);
    skip_verbose(rp);
    if (rp->pos >= rp->len || rp->pat[rp->pos] != ')') {
      py_throw("PatternError", "missing ), unterminated subpattern");
    }
    rp->pos++;
    if (!capturing) {
      return inner;
    }
    int gs = emit_node(rp->prog, NODE_GROUP_START);
    int ge = emit_node(rp->prog, NODE_GROUP_END);
    rp->prog->nodes[gs].group = grp;
    rp->prog->nodes[ge].group = grp;
    rp->prog->nodes[gs].out = inner.start;
    rp->prog->nodes[inner.end].out = ge;
    return (Frag){gs, ge};
  }
  int n = emit_node(rp->prog, NODE_LITERAL);
  rp->prog->nodes[n].ch = ch;
  return (Frag){n, n};
}

static Frag parse_piece(ReParser *rp) {
  skip_verbose(rp);
  size_t saved = rp->pos;
  Frag atom = parse_atom(rp);
  skip_verbose(rp);
  if (rp->pos >= rp->len) {
    return atom;
  }
  char q = rp->pat[rp->pos];
  if (q == '*' || q == '+' || q == '?') {
    rp->pos++;
    int lazy = 0;
    if (rp->pos < rp->len && rp->pat[rp->pos] == '?') {
      lazy = 1;
      rp->pos++;
    }
    int split = emit_node(rp->prog, NODE_SPLIT);
    int end = emit_node(rp->prog, NODE_EMPTY);
    if (q == '*') {
      rp->prog->nodes[split].out = lazy ? end : atom.start;
      rp->prog->nodes[split].out1 = lazy ? atom.start : end;
      rp->prog->nodes[atom.end].out = split;
      return (Frag){split, end};
    }
    if (q == '+') {
      rp->prog->nodes[atom.end].out = split;
      rp->prog->nodes[split].out = lazy ? end : atom.start;
      rp->prog->nodes[split].out1 = lazy ? atom.start : end;
      return (Frag){atom.start, end};
    }
    rp->prog->nodes[split].out = lazy ? end : atom.start;
    rp->prog->nodes[split].out1 = lazy ? atom.start : end;
    rp->prog->nodes[atom.end].out = end;
    return (Frag){split, end};
  }
  if (q == '{') {
    size_t brace_pos = rp->pos;
    rp->pos++;
    int min_rep = 0, max_rep = -1;
    if (parse_int_digits(rp, &min_rep)) {
      if (rp->pos < rp->len && rp->pat[rp->pos] == '}') {
        max_rep = min_rep;
        rp->pos++;
      } else if (rp->pos < rp->len && rp->pat[rp->pos] == ',') {
        rp->pos++;
        if (rp->pos < rp->len && rp->pat[rp->pos] == '}') {
          max_rep = -1;
          rp->pos++;
        } else if (parse_int_digits(rp, &max_rep) && rp->pos < rp->len &&
                   rp->pat[rp->pos] == '}') {
          rp->pos++;
        } else {
          rp->pos = brace_pos;
          return atom;
        }
      } else {
        rp->pos = brace_pos;
        return atom;
      }
      int lazy = 0;
      if (rp->pos < rp->len && rp->pat[rp->pos] == '?') {
        lazy = 1;
        rp->pos++;
      }
      if (max_rep >= 0 && max_rep < min_rep) {
        py_throw("PatternError", "min repeat greater than max repeat");
      }
      size_t after_pos = rp->pos;
      int head = emit_node(rp->prog, NODE_EMPTY);
      int tail = head;
      /* Re-parse the atom for each required copy, keeping node graph clean. */
      int first_used = 0;
      if (min_rep > 0) {
        rp->prog->nodes[tail].out = atom.start;
        tail = atom.end;
        first_used = 1;
        for (int i = 1; i < min_rep; i++) {
          rp->pos = saved;
          Frag copy = parse_atom(rp);
          rp->prog->nodes[tail].out = copy.start;
          tail = copy.end;
        }
      }
      if (max_rep < 0) {
        Frag loop_atom;
        if (!first_used) {
          loop_atom = atom;
        } else {
          rp->pos = saved;
          loop_atom = parse_atom(rp);
        }
        int split = emit_node(rp->prog, NODE_SPLIT);
        int end = emit_node(rp->prog, NODE_EMPTY);
        rp->prog->nodes[tail].out = split;
        rp->prog->nodes[split].out = lazy ? end : loop_atom.start;
        rp->prog->nodes[split].out1 = lazy ? loop_atom.start : end;
        rp->prog->nodes[loop_atom.end].out = split;
        tail = end;
      } else {
        int end = emit_node(rp->prog, NODE_EMPTY);
        for (int i = min_rep; i < max_rep; i++) {
          Frag opt;
          if (!first_used && i == min_rep) {
            opt = atom;
            first_used = 1;
          } else {
            rp->pos = saved;
            opt = parse_atom(rp);
          }
          int split = emit_node(rp->prog, NODE_SPLIT);
          int next = emit_node(rp->prog, NODE_EMPTY);
          rp->prog->nodes[tail].out = split;
          rp->prog->nodes[split].out = lazy ? next : opt.start;
          rp->prog->nodes[split].out1 = lazy ? opt.start : next;
          rp->prog->nodes[opt.end].out = next;
          tail = next;
        }
        rp->prog->nodes[tail].out = end;
        tail = end;
      }
      rp->pos = after_pos;
      return (Frag){head, tail};
    }
    rp->pos = brace_pos;
  }
  (void)clone_frag;
  return atom;
}

static Frag parse_seq(ReParser *rp) {
  int head = emit_node(rp->prog, NODE_EMPTY);
  int tail = head;
  while (rp->pos < rp->len) {
    skip_verbose(rp);
    if (rp->pos >= rp->len) {
      break;
    }
    char c = rp->pat[rp->pos];
    if (c == '|' || c == ')') {
      break;
    }
    Frag piece = parse_piece(rp);
    rp->prog->nodes[tail].out = piece.start;
    tail = piece.end;
  }
  return (Frag){head, tail};
}

static Frag parse_alt(ReParser *rp) {
  Frag left = parse_seq(rp);
  skip_verbose(rp);
  if (rp->pos >= rp->len || rp->pat[rp->pos] != '|') {
    return left;
  }
  int end = emit_node(rp->prog, NODE_EMPTY);
  int cur = emit_node(rp->prog, NODE_SPLIT);
  rp->prog->nodes[cur].out = left.start;
  rp->prog->nodes[left.end].out = end;
  while (rp->pos < rp->len && rp->pat[rp->pos] == '|') {
    rp->pos++;
    Frag branch = parse_seq(rp);
    skip_verbose(rp);
    if (rp->pos < rp->len && rp->pat[rp->pos] == '|') {
      int next_split = emit_node(rp->prog, NODE_SPLIT);
      rp->prog->nodes[cur].out1 = next_split;
      rp->prog->nodes[next_split].out = branch.start;
      rp->prog->nodes[branch.end].out = end;
      cur = next_split;
    } else {
      rp->prog->nodes[cur].out1 = branch.start;
      rp->prog->nodes[branch.end].out = end;
    }
  }
  return (Frag){cur, end};
}

static ReProg *re_compile_prog(const char *pat, size_t len, int flags) {
  ReProg *p = (ReProg *)calloc(1, sizeof(ReProg));
  if (!p) {
    py_throw("RuntimeError", "out of memory");
  }
  p->flags = flags;
  p->pat_len = len;
  p->pattern = (char *)malloc(len + 1);
  memcpy(p->pattern, pat, len);
  p->pattern[len] = 0;

  ReParser rp = {p, pat, len, 0};
  Frag root = parse_alt(&rp);
  if (rp.pos < len) {
    py_throw("PatternError", "unbalanced parenthesis");
  }
  int match_node = emit_node(p, NODE_MATCH);
  p->nodes[root.end].out = match_node;
  return p;
}

static void re_free_prog(ReProg *p) {
  if (!p) {
    return;
  }
  for (int i = 0; i < RE_MAX_GROUPS; i++) {
    free(p->group_names[i]);
  }
  free(p->pattern);
  free(p);
}

static int re_exec_node2(const ReProg *p, int node_idx, const char *str, size_t len,
                         size_t pos, ReState *st, int fullmatch) {
  if (++st->steps > RE_MAX_STEPS) {
    return 0;
  }
  if (node_idx < 0) {
    return 0;
  }
  const ReNode *n = &p->nodes[node_idx];
  if (n->op == NODE_MATCH) {
    if (fullmatch && pos != len) {
      return 0;
    }
    st->end[0] = (int)pos;
    return 1;
  }
  switch (n->op) {
  case NODE_EMPTY:
  case NODE_JMP:
    return re_exec_node2(p, n->out, str, len, pos, st, fullmatch);
  case NODE_LITERAL: {
    if (pos >= len) {
      return 0;
    }
    int b = (unsigned char)str[pos];
    int ok = (p->flags & RE_IGNORECASE) ? (ascii_lower(b) == ascii_lower(n->ch))
                                        : (b == n->ch);
    return ok && re_exec_node2(p, n->out, str, len, pos + 1, st, fullmatch);
  }
  case NODE_ANY: {
    if (pos >= len) {
      return 0;
    }
    if (!(p->flags & RE_DOTALL) && str[pos] == '\n') {
      return 0;
    }
    return re_exec_node2(p, n->out, str, len, pos + 1, st, fullmatch);
  }
  case NODE_CLASS: {
    if (pos >= len) {
      return 0;
    }
    if (!cls_test(&p->classes[n->cls_index], (unsigned char)str[pos],
                  p->flags & RE_IGNORECASE)) {
      return 0;
    }
    return re_exec_node2(p, n->out, str, len, pos + 1, st, fullmatch);
  }
  case NODE_ANCHOR_BOL: {
    int ok =
        (pos == 0) || ((p->flags & RE_MULTILINE) && pos > 0 && str[pos - 1] == '\n');
    return ok && re_exec_node2(p, n->out, str, len, pos, st, fullmatch);
  }
  case NODE_ANCHOR_EOL: {
    int ok =
        (pos == len) || ((p->flags & RE_MULTILINE) && pos < len && str[pos] == '\n');
    return ok && re_exec_node2(p, n->out, str, len, pos, st, fullmatch);
  }
  case NODE_ANCHOR_BOS:
    return (pos == 0) && re_exec_node2(p, n->out, str, len, pos, st, fullmatch);
  case NODE_ANCHOR_EOS:
    return (pos == len) && re_exec_node2(p, n->out, str, len, pos, st, fullmatch);
  case NODE_WORD_BOUNDARY:
  case NODE_NON_WORD_BOUNDARY: {
    int left = pos > 0 && is_word_char((unsigned char)str[pos - 1]);
    int right = pos < len && is_word_char((unsigned char)str[pos]);
    int bound = (left != right);
    int ok = (n->op == NODE_WORD_BOUNDARY) ? bound : !bound;
    return ok && re_exec_node2(p, n->out, str, len, pos, st, fullmatch);
  }
  case NODE_GROUP_START: {
    int prev = st->start[n->group];
    st->start[n->group] = (int)pos;
    if (re_exec_node2(p, n->out, str, len, pos, st, fullmatch)) {
      return 1;
    }
    st->start[n->group] = prev;
    return 0;
  }
  case NODE_GROUP_END: {
    int prev = st->end[n->group], last = st->last;
    st->last = n->group;
    st->end[n->group] = (int)pos;
    if (re_exec_node2(p, n->out, str, len, pos, st, fullmatch)) {
      return 1;
    }
    st->end[n->group] = prev;
    st->last = last;
    return 0;
  }
  case NODE_BACKREF: {
    int g = n->group;
    if (g > p->group_count || st->start[g] < 0 || st->end[g] < 0) {
      return 0;
    }
    size_t glen = (size_t)(st->end[g] - st->start[g]);
    if (pos + glen > len) {
      return 0;
    }
    for (size_t i = 0; i < glen; i++) {
      int a = (unsigned char)str[st->start[g] + i];
      int b = (unsigned char)str[pos + i];
      if ((p->flags & RE_IGNORECASE) ? (ascii_lower(a) != ascii_lower(b)) : (a != b)) {
        return 0;
      }
    }
    return re_exec_node2(p, n->out, str, len, pos + glen, st, fullmatch);
  }
  case NODE_SPLIT: {
    if (re_exec_node2(p, n->out, str, len, pos, st, fullmatch)) {
      return 1;
    }
    return re_exec_node2(p, n->out1, str, len, pos, st, fullmatch);
  }
  default:
    return 0;
  }
}

static int re_search_bytes(const ReProg *p, const char *str, size_t len,
                           size_t start_pos, int anchored, int fullmatch,
                           ReState *out_state) {
  size_t max_start = anchored ? start_pos : len;
  for (size_t pos = start_pos; pos <= max_start; pos++) {
    ReState st;
    for (int i = 0; i < RE_MAX_GROUPS; i++) {
      st.start[i] = -1;
      st.end[i] = -1;
    }
    st.steps = 0;
    st.last = 0;
    st.start[0] = (int)pos;
    if (re_exec_node2(p, 0, str, len, pos, &st, fullmatch)) {
      *out_state = st;
      return 1;
    }
  }
  return 0;
}

static size_t utf8_to_cp_index(const char *s, size_t byte_idx) {
  size_t cp = 0;
  for (size_t i = 0; i < byte_idx;) {
    unsigned char b = (unsigned char)s[i];
    if (b < 0x80) {
      i += 1;
    } else if ((b & 0xe0) == 0xc0) {
      i += 2;
    } else if ((b & 0xf0) == 0xe0) {
      i += 3;
    } else {
      i += 4;
    }
    cp++;
  }
  return cp;
}

static size_t cp_to_byte_index(const char *s, size_t len, size_t cp_idx) {
  size_t i = 0, cp = 0;
  while (i < len && cp < cp_idx) {
    unsigned char b = (unsigned char)s[i];
    if (b < 0x80) {
      i += 1;
    } else if ((b & 0xe0) == 0xc0) {
      i += 2;
    } else if ((b & 0xf0) == 0xe0) {
      i += 3;
    } else {
      i += 4;
    }
    cp++;
  }
  return i;
}

static int resolve_group_index(zx_value match, zx_value idx_val) {
  if (zxv_is_number(idx_val)) {
    int idx = (int)zxv_as_number(idx_val);
    int ngroups = (int)zxv_as_number(zxv_get(match, zxv_string("_ngroups")));
    if (idx < 0 || idx > ngroups) {
      py_throw("IndexError", "no such group");
    }
    return idx;
  }
  if (zxv_is_string(idx_val)) {
    zx_value gmap = zxv_get(match, zxv_string("_groupindex"));
    zx_value mapped = zxv_get(gmap, idx_val);
    if (zxv_is_number(mapped)) {
      return (int)zxv_as_number(mapped);
    }
    py_throw("IndexError", "no such group");
  }
  py_throw("TypeError", "group index must be int or str");
}

static zx_value match_group(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  (void)kw;
  zx_value starts = zxv_get(self, zxv_string("_starts"));
  zx_value ends = zxv_get(self, zxv_string("_ends"));
  zx_value str = zxv_get(self, zxv_string("string"));
  if (n <= 1) {
    int idx = n == 0 ? 0 : resolve_group_index(self, zxv_get(args, zxv_number(0)));
    int s = (int)zxv_as_number(zxv_get(starts, zxv_number((double)idx)));
    int e = (int)zxv_as_number(zxv_get(ends, zxv_number((double)idx)));
    if (s < 0 || e < 0) {
      return zxv_null();
    }
    return zxv_method2(str, "slice", zxv_number((double)s), zxv_number((double)e));
  }
  zx_value tuple = zxv_array();
  for (size_t i = 0; i < n; i++) {
    int idx = resolve_group_index(self, zxv_get(args, zxv_number((double)i)));
    int s = (int)zxv_as_number(zxv_get(starts, zxv_number((double)idx)));
    int e = (int)zxv_as_number(zxv_get(ends, zxv_number((double)idx)));
    zx_value piece = (s < 0 || e < 0) ? zxv_null()
                                      : zxv_method2(str, "slice", zxv_number((double)s),
                                                    zxv_number((double)e));
    zxv_set(tuple, zxv_number((double)i), piece);
  }
  return py_tuple_from_array(tuple);
}

static zx_value match_groups(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  zx_value def = py_arg(args, n, 0, kw, "default", zxv_null());
  int ngroups = (int)zxv_as_number(zxv_get(self, zxv_string("_ngroups")));
  zx_value starts = zxv_get(self, zxv_string("_starts"));
  zx_value ends = zxv_get(self, zxv_string("_ends"));
  zx_value str = zxv_get(self, zxv_string("string"));
  zx_value out = zxv_array();
  for (int i = 1; i <= ngroups; i++) {
    int s = (int)zxv_as_number(zxv_get(starts, zxv_number((double)i)));
    int e = (int)zxv_as_number(zxv_get(ends, zxv_number((double)i)));
    zx_value val = (s < 0 || e < 0) ? def
                                    : zxv_method2(str, "slice", zxv_number((double)s),
                                                  zxv_number((double)e));
    zxv_set(out, zxv_number((double)(i - 1)), val);
  }
  return py_tuple_from_array(out);
}

static zx_value match_groupdict(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  zx_value def = py_arg(args, n, 0, kw, "default", zxv_null());
  zx_value gmap = zxv_get(self, zxv_string("_groupindex"));
  zx_value keys = zxv_keys(gmap);
  size_t klen = (size_t)zxv_length(keys);
  zx_value starts = zxv_get(self, zxv_string("_starts"));
  zx_value ends = zxv_get(self, zxv_string("_ends"));
  zx_value str = zxv_get(self, zxv_string("string"));
  zx_value dict = zxv_object();
  for (size_t i = 0; i < klen; i++) {
    zx_value name = zxv_get(keys, zxv_number((double)i));
    int idx = (int)zxv_as_number(zxv_get(gmap, name));
    int s = (int)zxv_as_number(zxv_get(starts, zxv_number((double)idx)));
    int e = (int)zxv_as_number(zxv_get(ends, zxv_number((double)idx)));
    zx_value val = (s < 0 || e < 0) ? def
                                    : zxv_method2(str, "slice", zxv_number((double)s),
                                                  zxv_number((double)e));
    zxv_set(dict, name, val);
  }
  return dict;
}

static zx_value match_start(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  (void)kw;
  int idx = n == 0 ? 0 : resolve_group_index(self, zxv_get(args, zxv_number(0)));
  return zxv_get(zxv_get(self, zxv_string("_starts")), zxv_number((double)idx));
}

static zx_value match_end(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  (void)kw;
  int idx = n == 0 ? 0 : resolve_group_index(self, zxv_get(args, zxv_number(0)));
  return zxv_get(zxv_get(self, zxv_string("_ends")), zxv_number((double)idx));
}

static zx_value match_span(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  (void)kw;
  int idx = n == 0 ? 0 : resolve_group_index(self, zxv_get(args, zxv_number(0)));
  zx_value s = zxv_get(zxv_get(self, zxv_string("_starts")), zxv_number((double)idx));
  zx_value e = zxv_get(zxv_get(self, zxv_string("_ends")), zxv_number((double)idx));
  return py_tuple_from_array(zxv_list(s, e));
}

static zx_value match_getitem(zx_value self, zx_value args) {
  return match_group(self, args);
}

static zx_value match_str(zx_value self, zx_value args) {
  (void)args;
  zx_value span = match_span(self, zxv_array());
  zx_value s = zxv_get(span, zxv_number(0));
  zx_value e = zxv_get(span, zxv_number(1));
  zx_value text = match_group(self, zxv_array());
  return zxv_concat(
      zxv_concat(zxv_string("<re.Match object; span=("), zxv_to_string(s)),
      zxv_concat(zxv_string(", "),
                 zxv_concat(zxv_to_string(e),
                            zxv_concat(zxv_string("), match='"),
                                       zxv_concat(text, zxv_string("'>"))))));
}

static Value match_expand(Value self, Value args);

static zx_value build_match_object(const ReProg *prog, zx_value pattern_obj,
                                   zx_value str_obj, const char *utf8,
                                   const ReState *st, zx_value gindex) {
  zx_value starts = zxv_array();
  zx_value ends = zxv_array();
  for (int i = 0; i <= prog->group_count; i++) {
    int s_cp =
        st->start[i] < 0 ? -1 : (int)utf8_to_cp_index(utf8, (size_t)st->start[i]);
    int e_cp = st->end[i] < 0 ? -1 : (int)utf8_to_cp_index(utf8, (size_t)st->end[i]);
    zxv_set(starts, zxv_number((double)i), zxv_number((double)s_cp));
    zxv_set(ends, zxv_number((double)i), zxv_number((double)e_cp));
  }
  zx_value m = zxv_record("string", str_obj, "re", pattern_obj, "pos", zxv_number(0),
                          "endpos", zxv_number(zxv_length(str_obj)), "_starts", starts,
                          "_ends", ends, "_ngroups",
                          zxv_number((double)prog->group_count), "_groupindex", gindex);
  zx_set(m, "$type", zx_get(pattern_obj, "_matchType"));
  zx_set(m, "lastindex", st->last ? zx(st->last) : zx_null());
  zx_set(m, "lastgroup",
         st->last && prog->group_names[st->last] ? zx(prog->group_names[st->last])
                                                 : zx_null());
  Value regs = zx_array();
  for (int i = 0; i <= prog->group_count; i++) {
    zx_set(regs, i, py_tuple_from_array(zx_list(zx_get(starts, i), zx_get(ends, i))));
  }
  zx_set(m, "regs", py_tuple_from_array(regs));
  zx_set(m, "expand", zxv_bind(match_expand, m));
  zxv_set(m, zxv_string("group"), zxv_bind(match_group, m));
  zxv_set(m, zxv_string("groups"), zxv_bind(match_groups, m));
  zxv_set(m, zxv_string("groupdict"), zxv_bind(match_groupdict, m));
  zxv_set(m, zxv_string("start"), zxv_bind(match_start, m));
  zxv_set(m, zxv_string("end"), zxv_bind(match_end, m));
  zxv_set(m, zxv_string("span"), zxv_bind(match_span, m));
  zxv_set(m, zxv_string("__getitem__"), zxv_bind(match_getitem, m));
  zxv_set(m, zxv_string("__str__"), zxv_bind(match_str, m));
  zxv_set(m, zxv_string("__repr__"), zxv_bind(match_str, m));
  return m;
}

static zx_value pattern_exec(zx_value self, zx_value args, int anchored,
                             int fullmatch) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  zx_value str_val = py_require_arg(args, n, 0, kw, "string");
  double pos = zx_number(py_arg(args, n, 1, kw, "pos", zx(0)));
  size_t pat_len = 0, str_len = 0;
  char *pat = py_cstr(zxv_get(self, zxv_string("pattern")), &pat_len);
  char *str = py_cstr(str_val, &str_len);
  int flags = (int)zxv_as_number(zxv_get(self, zxv_string("flags")));
  ReProg *prog = re_compile_prog(pat, pat_len, flags);
  size_t chars = utf8_to_cp_index(str, str_len);
  double end = zx_number(py_arg(args, n, 2, kw, "endpos", zx(chars)));
  end = end < 0 ? 0 : end > chars ? chars : end;
  pos = pos < 0 ? 0 : pos > chars ? chars : pos;
  str_len = cp_to_byte_index(str, str_len, (size_t)end);
  size_t start_byte = cp_to_byte_index(str, str_len, (size_t)pos);
  ReState st;
  int found = pos <= end &&
              re_search_bytes(prog, str, str_len, start_byte, anchored, fullmatch, &st);
  zx_value res = found ? build_match_object(prog, self, str_val, str, &st,
                                            zxv_get(self, zxv_string("groupindex")))
                       : zxv_null();
  if (found) {
    zx_set(res, "pos", pos);
    zx_set(res, "endpos", end);
  }
  re_free_prog(prog);
  free(pat);
  free(str);
  return res;
}

static zx_value pat_match(zx_value self, zx_value args) {
  return pattern_exec(self, args, 1, 0);
}

static zx_value pat_search(zx_value self, zx_value args) {
  return pattern_exec(self, args, 0, 0);
}

static zx_value pat_fullmatch(zx_value self, zx_value args) {
  return pattern_exec(self, args, 1, 1);
}

static zx_value pat_findall(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  zx_value str_val = py_require_arg(args, n, 0, kw, "string");
  size_t pat_len = 0, str_len = 0;
  char *pat = py_cstr(zxv_get(self, zxv_string("pattern")), &pat_len);
  char *str = py_cstr(str_val, &str_len);
  int flags = (int)zxv_as_number(zxv_get(self, zxv_string("flags")));
  ReProg *prog = re_compile_prog(pat, pat_len, flags);
  zx_value out = zxv_array();
  size_t pos = 0, count = 0;
  ReState st;
  while (pos <= str_len && re_search_bytes(prog, str, str_len, pos, 0, 0, &st)) {
    if (prog->group_count == 0) {
      zxv_set(out, zxv_number((double)count++),
              py_str_n(str + st.start[0], (size_t)(st.end[0] - st.start[0])));
    } else if (prog->group_count == 1) {
      zx_value v = (st.start[1] < 0)
                       ? __zxv_empty_string()
                       : py_str_n(str + st.start[1], (size_t)(st.end[1] - st.start[1]));
      zxv_set(out, zxv_number((double)count++), v);
    } else {
      zx_value tup = zxv_array();
      for (int g = 1; g <= prog->group_count; g++) {
        zx_value v = (st.start[g] < 0) ? __zxv_empty_string()
                                       : py_str_n(str + st.start[g],
                                                  (size_t)(st.end[g] - st.start[g]));
        zxv_set(tup, zxv_number((double)(g - 1)), v);
      }
      zxv_set(out, zxv_number((double)count++), py_tuple_from_array(tup));
    }
    pos = (size_t)st.end[0];
    if (st.end[0] == st.start[0]) {
      pos++;
    }
  }
  re_free_prog(prog);
  free(pat);
  free(str);
  return out;
}

static zx_value pat_finditer(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  zx_value str_val = py_require_arg(args, n, 0, kw, "string");
  size_t pat_len = 0, str_len = 0;
  char *pat = py_cstr(zxv_get(self, zxv_string("pattern")), &pat_len);
  char *str = py_cstr(str_val, &str_len);
  int flags = (int)zxv_as_number(zxv_get(self, zxv_string("flags")));
  ReProg *prog = re_compile_prog(pat, pat_len, flags);
  zx_value gindex = zxv_get(self, zxv_string("groupindex"));
  zx_value out = zxv_array();
  size_t pos = 0, count = 0;
  ReState st;
  while (pos <= str_len && re_search_bytes(prog, str, str_len, pos, 0, 0, &st)) {
    zxv_set(out, zxv_number((double)count++),
            build_match_object(prog, self, str_val, str, &st, gindex));
    pos = (size_t)st.end[0];
    if (st.end[0] == st.start[0]) {
      pos++;
    }
  }
  re_free_prog(prog);
  free(pat);
  free(str);
  return out;
}

static zx_value expand_replacement(const char *repl, size_t rlen, const char *str,
                                   const ReState *st, int ngroups) {
  zx_value parts = zxv_array();
  size_t idx = 0, seg = 0;
  for (size_t i = 0; i < rlen; i++) {
    if (repl[i] == '\\' && i + 1 < rlen) {
      char next = repl[i + 1];
      if (next >= '0' && next <= '9') {
        if (i > seg) {
          zxv_set(parts, zxv_number((double)idx++), py_str_n(repl + seg, i - seg));
        }
        int g = next - '0';
        if (g <= ngroups && st->start[g] >= 0 && st->end[g] >= 0) {
          zxv_set(parts, zxv_number((double)idx++),
                  py_str_n(str + st->start[g], (size_t)(st->end[g] - st->start[g])));
        }
        i++;
        seg = i + 1;
      } else if (next == 'n' || next == 't' || next == 'r' || next == '\\') {
        if (i > seg) {
          zxv_set(parts, zxv_number((double)idx++), py_str_n(repl + seg, i - seg));
        }
        char ch = next == 'n' ? '\n' : next == 't' ? '\t' : next == 'r' ? '\r' : '\\';
        zxv_set(parts, zxv_number((double)idx++), py_str_n(&ch, 1));
        i++;
        seg = i + 1;
      }
    }
  }
  if (rlen > seg) {
    zxv_set(parts, zxv_number((double)idx++), py_str_n(repl + seg, rlen - seg));
  }
  return zxv_method1(parts, "join", __zxv_empty_string());
}

static zx_value pat_sub_impl(zx_value self, zx_value args, int with_count) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  zx_value repl_val = py_require_arg(args, n, 0, kw, "repl");
  zx_value str_val = py_require_arg(args, n, 1, kw, "string");
  int max_count = (int)zxv_as_number(py_arg(args, n, 2, kw, "count", zxv_number(0)));
  int is_fn = zxv_equal(zxv_typeof(repl_val), zxv_string("function"));
  size_t pat_len = 0, str_len = 0, repl_len = 0;
  char *pat = py_cstr(zxv_get(self, zxv_string("pattern")), &pat_len);
  char *str = py_cstr(str_val, &str_len);
  char *repl = is_fn ? NULL : py_cstr(repl_val, &repl_len);
  int flags = (int)zxv_as_number(zxv_get(self, zxv_string("flags")));
  ReProg *prog = re_compile_prog(pat, pat_len, flags);
  zx_value gindex = zxv_get(self, zxv_string("groupindex"));
  zx_value parts = zxv_array();
  size_t idx = 0, pos = 0, last_emit = 0;
  int subs = 0;
  ReState st;
  while (pos <= str_len && (max_count <= 0 || subs < max_count) &&
         re_search_bytes(prog, str, str_len, pos, 0, 0, &st)) {
    if ((size_t)st.start[0] > last_emit) {
      zxv_set(parts, zxv_number((double)idx++),
              py_str_n(str + last_emit, (size_t)st.start[0] - last_emit));
    }
    if (is_fn) {
      zx_value m = build_match_object(prog, self, str_val, str, &st, gindex);
      zxv_set(parts, zxv_number((double)idx++), zxv_to_string(zxv_call1(repl_val, m)));
    } else {
      zxv_set(parts, zxv_number((double)idx++),
              expand_replacement(repl, repl_len, str, &st, prog->group_count));
    }
    subs++;
    last_emit = (size_t)st.end[0];
    pos = last_emit;
    if (st.end[0] == st.start[0]) {
      if (pos < str_len) {
        size_t clen = 1;
        unsigned char b = (unsigned char)str[pos];
        if ((b & 0xe0) == 0xc0) {
          clen = 2;
        } else if ((b & 0xf0) == 0xe0) {
          clen = 3;
        } else if ((b & 0xf8) == 0xf0) {
          clen = 4;
        }
        zxv_set(parts, zxv_number((double)idx++), py_str_n(str + pos, clen));
        pos += clen;
        last_emit = pos;
      } else {
        pos++;
      }
    }
  }
  if (last_emit < str_len) {
    zxv_set(parts, zxv_number((double)idx++),
            py_str_n(str + last_emit, str_len - last_emit));
  }
  zx_value out = zxv_method1(parts, "join", __zxv_empty_string());
  re_free_prog(prog);
  free(pat);
  free(str);
  free(repl);
  return with_count ? py_tuple_from_array(zxv_list(out, zxv_number((double)subs)))
                    : out;
}

static zx_value pat_sub(zx_value self, zx_value args) {
  return pat_sub_impl(self, args, 0);
}

static zx_value pat_subn(zx_value self, zx_value args) {
  return pat_sub_impl(self, args, 1);
}

static zx_value pat_split(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  zx_value str_val = py_require_arg(args, n, 0, kw, "string");
  int maxsplit = (int)zxv_as_number(py_arg(args, n, 1, kw, "maxsplit", zxv_number(0)));
  size_t pat_len = 0, str_len = 0;
  char *pat = py_cstr(zxv_get(self, zxv_string("pattern")), &pat_len);
  char *str = py_cstr(str_val, &str_len);
  int flags = (int)zxv_as_number(zxv_get(self, zxv_string("flags")));
  ReProg *prog = re_compile_prog(pat, pat_len, flags);
  zx_value out = zxv_array();
  size_t idx = 0, pos = 0, last = 0;
  int splits = 0;
  ReState st;
  while (pos <= str_len && (maxsplit <= 0 || splits < maxsplit) &&
         re_search_bytes(prog, str, str_len, pos, 0, 0, &st)) {
    if (st.end[0] == st.start[0]) {
      pos++;
      continue;
    }
    zxv_set(out, zxv_number((double)idx++),
            py_str_n(str + last, (size_t)st.start[0] - last));
    for (int g = 1; g <= prog->group_count; g++) {
      zx_value gv = (st.start[g] < 0) ? zxv_null()
                                      : py_str_n(str + st.start[g],
                                                 (size_t)(st.end[g] - st.start[g]));
      zxv_set(out, zxv_number((double)idx++), gv);
    }
    splits++;
    last = (size_t)st.end[0];
    pos = last;
  }
  zxv_set(out, zxv_number((double)idx++), py_str_n(str + last, str_len - last));
  re_free_prog(prog);
  free(pat);
  free(str);
  return out;
}

static Value match_expand(Value self, Value args) {
  size_t n, len;
  char *format = py_cstr(zx_get(args, 0), &n);
  char *str = py_cstr(zx_get(self, "string"), &len);
  ReState state;
  int groups = (int)zx_number(zx_get(self, "_ngroups"));
  for (int i = 0; i <= groups; i++) {
    int start = (int)zx_number(zx_get(zx_get(self, "_starts"), i));
    int end = (int)zx_number(zx_get(zx_get(self, "_ends"), i));
    state.start[i] = start < 0 ? -1 : (int)cp_to_byte_index(str, len, (size_t)start);
    state.end[i] = end < 0 ? -1 : (int)cp_to_byte_index(str, len, (size_t)end);
  }
  Value result = expand_replacement(format, n, str, &state, groups);
  free(format);
  free(str);
  return result;
}

static Value scanner_next(Value ctx, Value args) {
  (void)args;
  Value scanner = zx_get(ctx, 0);
  if (zx_truth(zx_get(scanner, "done"))) {
    return zx_null();
  }
  Value str = zx_get(scanner, "string"), pos = zx_get(scanner, "cursor");
  Value result = pattern_exec(zx_get(scanner, "pattern"),
                              zx_list(str, pos, zx_get(scanner, "endpos")),
                              zx_truth(zx_get(ctx, 1)), 0);
  if (py_absent(result)) {
    zx_set(scanner, "done", zx_bool(1));
  } else {
    double end = zx_number(zx_method(result, "end"));
    if (end == zx_number(zx_method(result, "start"))) {
      end++;
    }
    if (end > zx_number(zx_get(result, "endpos"))) {
      zx_set(scanner, "done", zx_bool(1));
    }
    zx_set(scanner, "cursor", end);
    zx_set(result, "pos", zx_get(scanner, "pos"));
  }
  return result;
}

static Value pat_scanner(Value self, Value args) {
  Value kw;
  size_t n = py_split_args(args, &kw);
  Value str = py_require_arg(args, n, 0, kw, "string");
  Value pos = py_arg(args, n, 1, kw, "pos", zx(0));
  Value end = py_arg(args, n, 2, kw, "endpos", zx(zx_length(str)));
  Value scanner = zx_props("pattern", self, "string", str, "pos", pos, "cursor", pos,
                           "endpos", end);
  zx_set(scanner, "match", zxv_bind(scanner_next, zx_list(scanner, 1)));
  zx_set(scanner, "search", zxv_bind(scanner_next, zx_list(scanner, 0)));
  return scanner;
}

static Value pattern_error(Value ctx, Value args) {
  (void)ctx;
  Value msg = zx_get(args, 0), pattern = zx_get(args, 1), pos = zx_get(args, 2);
  Value err = zx_props("kind", "PatternError", "message", msg, "msg", msg, "pattern",
                       py_absent(pattern) ? zx_null() : pattern, "pos",
                       py_absent(pos) ? zx_null() : pos, "lineno", zx_null(), "colno",
                       zx_null());
  if (!py_absent(pos) && !py_absent(pattern)) {
    int line = 1, col = 1;
    for (int i = 0; i < zx_number(pos) && i < zx_length(pattern); i++) {
      if (zx_char_code(pattern, i) == 10) {
        line++;
        col = 1;
      } else {
        col++;
      }
    }
    zx_set(err, "lineno", line);
    zx_set(err, "colno", col);
  }
  return err;
}

static Value regex_flag(Value ctx, Value args) {
  (void)ctx;
  Value v = zx_get(args, 0);
  if (!zxv_is_number(v) || zx_number(v) != floor(zx_number(v))) {
    py_throw("ValueError", "not a regex flag");
  }
  return v;
}

static zx_value re_compile_fn(zx_value ctx, zx_value args) {
  (void)ctx;
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  zx_value pat_val = py_require_arg(args, n, 0, kw, "pattern");
  if (!zxv_is_string(pat_val) && !py_absent(zxv_get(pat_val, zxv_string("pattern")))) {
    return pat_val;
  }
  int flags = (int)zxv_as_number(py_arg(args, n, 1, kw, "flags", zxv_number(0)));
  if (zxv_is_string(pat_val)) {
    if (flags & 4) {
      py_throw("ValueError", "cannot use LOCALE flag with a str pattern");
    }
    if (!(flags & RE_ASCII)) {
      flags |= 32;
    }
  }
  Value cache = zx_get(ctx, "cache");
  Value key = zx_join(zx_text(flags), ":", pat_val);
  Value cached = zx_get(cache, key);
  if (!py_absent(cached)) {
    return cached;
  }
  size_t pat_len = 0;
  char *pat = py_cstr(pat_val, &pat_len);
  ReProg *prog = re_compile_prog(pat, pat_len, flags);
  zx_value gindex = zxv_object();
  for (int i = 1; i <= prog->group_count; i++) {
    if (prog->group_names[i]) {
      zxv_set(gindex, zxv_string(prog->group_names[i]), zxv_number((double)i));
    }
  }
  zx_value obj =
      zxv_record("pattern", pat_val, "flags", zxv_number((double)flags), "groups",
                 zxv_number((double)prog->group_count), "groupindex", gindex);
  re_free_prog(prog);
  free(pat);
  zx_set(obj, "$type", zx_get(ctx, "Pattern"));
  zx_set(obj, "_matchType", zx_get(ctx, "Match"));
  zx_set(obj, "scanner", zxv_bind(pat_scanner, obj));
  if (zx_number(zx_get(ctx, "size")) >= 512) {
    cache = zx_object();
    zx_set(ctx, "cache", cache);
    zx_set(ctx, "size", 0);
  }
  zx_set(cache, key, obj);
  zx_set(ctx, "size", zx_number(zx_get(ctx, "size")) + 1);
  zxv_set(obj, zxv_string("match"), zxv_bind(pat_match, obj));
  zxv_set(obj, zxv_string("search"), zxv_bind(pat_search, obj));
  zxv_set(obj, zxv_string("fullmatch"), zxv_bind(pat_fullmatch, obj));
  zxv_set(obj, zxv_string("findall"), zxv_bind(pat_findall, obj));
  zxv_set(obj, zxv_string("finditer"), zxv_bind(pat_finditer, obj));
  zxv_set(obj, zxv_string("sub"), zxv_bind(pat_sub, obj));
  zxv_set(obj, zxv_string("subn"), zxv_bind(pat_subn, obj));
  zxv_set(obj, zxv_string("split"), zxv_bind(pat_split, obj));
  return obj;
}

static zx_value slice_args_from_1(zx_value args, size_t n, size_t max_count,
                                  zx_value kw) {
  zx_value out = zxv_array();
  size_t limit = n < 1 + max_count ? n : 1 + max_count;
  for (size_t i = 1; i < limit; i++) {
    zxv_set(out, zxv_number((double)(i - 1)), zxv_get(args, zxv_number((double)i)));
  }
  if (!py_absent(kw)) {
    zxv_set(out, zxv_number(zxv_length(out)), zxv_record("$keywords", kw));
  }
  return out;
}

static zx_value re_top_dispatch(zx_value mode_val, zx_value args) {
  int mode = (int)zx_number(zx_get(mode_val, 0));
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  zx_value pat_val = py_require_arg(args, n, 0, kw, "pattern");
  zx_value flags_val = py_arg(args, n,
                              (mode == 4 || mode == 5) ? 4
                              : mode == 6              ? 3
                                                       : 2,
                              kw, "flags", zxv_number(0));
  zx_value compiled = re_compile_fn(zx_get(mode_val, 1), zxv_list(pat_val, flags_val));
  if (mode == 0) {
    return pat_match(compiled, slice_args_from_1(args, n, 1, kw));
  }
  if (mode == 1) {
    return pat_search(compiled, slice_args_from_1(args, n, 1, kw));
  }
  if (mode == 2) {
    return pat_fullmatch(compiled, slice_args_from_1(args, n, 1, kw));
  }
  if (mode == 3) {
    return pat_findall(compiled, slice_args_from_1(args, n, 1, kw));
  }
  if (mode == 4) {
    return pat_sub(compiled, slice_args_from_1(args, n, 3, kw));
  }
  if (mode == 5) {
    return pat_subn(compiled, slice_args_from_1(args, n, 3, kw));
  }
  if (mode == 6) {
    return pat_split(compiled, slice_args_from_1(args, n, 2, kw));
  }
  return pat_finditer(compiled, slice_args_from_1(args, n, 1, kw));
}

static zx_value re_escape(zx_value ctx, zx_value args) {
  (void)ctx;
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  zx_value pat_val = py_require_arg(args, n, 0, kw, "pattern");
  size_t len = 0;
  char *s = py_cstr(pat_val, &len);
  char *out = (char *)malloc(len * 2 + 1);
  size_t pos = 0;
  const char *special = "()[]{}?*+-|^$\\.&~# \t\n\r\v\f";
  for (size_t i = 0; i < len; i++) {
    if (strchr(special, s[i])) {
      out[pos++] = '\\';
    }
    out[pos++] = s[i];
  }
  zx_value res = py_str_n(out, pos);
  free(s);
  free(out);
  return res;
}

static zx_value re_purge(zx_value ctx, zx_value args) {
  (void)args;
  zx_set(ctx, "cache", zx_object());
  zx_set(ctx, "size", 0);
  return zx_null();
}

static Value regex_type(Value name, Value args) {
  (void)args;
  py_throw_val("TypeError", zx_join("cannot create 're.", name, "' instances"));
}

static void zx_module_init(void) {
  Value pattern = zxv_bind(regex_type, zx("Pattern")),
        match = zxv_bind(regex_type, zx("Match"));
  zx_set(pattern, "__name__", "Pattern");
  zx_set(match, "__name__", "Match");
  Value state =
      zx_props("Pattern", pattern, "Match", match, "cache", zx_object(), "size", 0);
  Value error = zxv_bind(pattern_error, zx_undefined());
  zx_set(error, "kind", "PatternError");
  zx_set(error, "__name__", "PatternError");
  zxv_export("Pattern", pattern, "any");
  zxv_export("Match", match, "any");
  zxv_export("PatternError", error, "any");
  zxv_export("error", error, "any");
  zxv_export("RegexFlag", zxv_bind(regex_flag, zx_undefined()),
             "(value: number) => number");
  zxv_export("L", zx(4), "number");
  zxv_export("LOCALE", zx(4), "number");
  zxv_export("U", zx(32), "number");
  zxv_export("UNICODE", zx(32), "number");
  zxv_export("compile", zxv_bind(re_compile_fn, state),
             "(pattern: string, flags?: number) => any");
  zxv_export("match", zxv_bind(re_top_dispatch, zx_list(0, state)),
             "(pattern: string, text: string, flags?: number) => any");
  zxv_export("search", zxv_bind(re_top_dispatch, zx_list(1, state)),
             "(pattern: string, text: string, flags?: number) => any");
  zxv_export("fullmatch", zxv_bind(re_top_dispatch, zx_list(2, state)),
             "(pattern: string, text: string, flags?: number) => any");
  zxv_export("findall", zxv_bind(re_top_dispatch, zx_list(3, state)),
             "(pattern: string, text: string, flags?: number) => any[]");
  zxv_export("sub", zxv_bind(re_top_dispatch, zx_list(4, state)),
             "(pattern: string, repl: any, text: string, count?: number, flags?: "
             "number) => string");
  zxv_export("subn", zxv_bind(re_top_dispatch, zx_list(5, state)),
             "(pattern: string, repl: any, text: string, count?: number, flags?: "
             "number) => any[]");
  zxv_export(
      "split", zxv_bind(re_top_dispatch, zx_list(6, state)),
      "(pattern: string, text: string, maxsplit?: number, flags?: number) => any[]");
  zxv_export("finditer", zxv_bind(re_top_dispatch, zx_list(7, state)),
             "(pattern: string, text: string, flags?: number) => any[]");
  zxv_export("escape", zxv_bind(re_escape, zxv_undefined()),
             "(pattern: string) => string");
  zxv_export("purge", zxv_bind(re_purge, state), "() => null");
  zxv_export("NOFLAG", zxv_number(0), "number");
  zxv_export("I", zxv_number(RE_IGNORECASE), "number");
  zxv_export("IGNORECASE", zxv_number(RE_IGNORECASE), "number");
  zxv_export("M", zxv_number(RE_MULTILINE), "number");
  zxv_export("MULTILINE", zxv_number(RE_MULTILINE), "number");
  zxv_export("S", zxv_number(RE_DOTALL), "number");
  zxv_export("DOTALL", zxv_number(RE_DOTALL), "number");
  zxv_export("X", zxv_number(RE_VERBOSE), "number");
  zxv_export("VERBOSE", zxv_number(RE_VERBOSE), "number");
  zxv_export("A", zxv_number(RE_ASCII), "number");
  zxv_export("ASCII", zxv_number(RE_ASCII), "number");
}
