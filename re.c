#include "../python/py_common.h"
#include "../python/py_text.h"
#include "../text/regex.h"
#include <zx.h>

#define RE_IGNORECASE 2
#define RE_MULTILINE 8
#define RE_DOTALL 16
#define RE_VERBOSE 64
#define RE_ASCII 256

static const char *pattern_error_message(ZxRegexError error) {
  switch (error) {
  case ZX_REGEX_NO_MEMORY:
    return "out of memory";
  case ZX_REGEX_STEP_LIMIT:
    return "regex match step limit exceeded";
  case ZX_REGEX_TOO_COMPLEX:
    return "regex pattern too complex";
  case ZX_REGEX_BAD_ESCAPE:
    return "bad escape (end of pattern)";
  case ZX_REGEX_SHORT_HEX_ESCAPE:
    return "incomplete \\x escape";
  case ZX_REGEX_TOO_MANY_CLASSES:
    return "too many character classes";
  case ZX_REGEX_BAD_CLASS_ESCAPE:
    return "bad escape in character class";
  case ZX_REGEX_BAD_RANGE:
    return "bad character range";
  case ZX_REGEX_UNCLOSED_CLASS:
    return "unterminated character set";
  case ZX_REGEX_UNCLOSED_NAME:
    return "unterminated group name";
  case ZX_REGEX_TOO_MANY_GROUPS:
    return "too many capturing groups";
  case ZX_REGEX_VARIABLE_LOOKBEHIND:
    return "look-behind requires fixed-width pattern";
  case ZX_REGEX_BAD_UTF8:
    return "invalid UTF-8 pattern";
  case ZX_REGEX_BAD_EXTENSION:
    return "unsupported group extension";
  case ZX_REGEX_UNCLOSED_GROUP:
    return "missing ), unterminated subpattern";
  case ZX_REGEX_BAD_REPEAT:
    return "min repeat greater than max repeat";
  case ZX_REGEX_UNBALANCED_GROUP:
    return "unbalanced parenthesis";
  default:
    return "invalid pattern";
  }
}

/* The shared regex engine accepts explicit lengths. Bytes keep the engine's
 * offsets, while str subjects are encoded and indexed by code point. */
static char *pattern_data(Value value, size_t *length) {
  return zxv_is_string(value) ? py_cstr(value, length)
                              : (char *)py_bytes_data(value, length);
}

static Value piece(int binary, const char *data, size_t size) {
  return binary ? py_make_bytes((const uint8_t *)data, size) : py_str_n(data, size);
}

static int check_subject(Value self, Value subject) {
  int binary = !zxv_is_string(zx_get(self, "pattern"));
  if (zxv_is_string(subject)) {
    if (binary) {
      py_throw("TypeError", "cannot use a bytes pattern on a string-like object");
    }
  } else if (!py_is_bytes(subject) &&
             (py_absent(subject) || !zx_truth(zx_get(subject, "$buffer")))) {
    py_throw_val("TypeError", zx_join("expected string or bytes-like object, got '",
                                      py_type_name(subject), "'"));
  } else if (!binary) {
    py_throw("TypeError", "cannot use a string pattern on a bytes-like object");
  }
  return binary;
}

/* The cache stores strings. Use one unit per byte and a separate namespace
 * so invalid UTF-8, embedded zeros and ASCII text cannot alias other keys. */
static Value pattern_key(Value pattern, int flags) {
  if (zxv_is_string(pattern)) {
    return zx_join(zx_text(flags), ":", pattern);
  }
  size_t size = (size_t)zx_length(pattern);
  unsigned short *units = malloc((size ? size : 1) * sizeof *units);
  if (!units) {
    py_throw("MemoryError", "out of memory");
  }
  for (size_t i = 0; i < size; i++) {
    units[i] = (unsigned short)zx_number(zx_get(pattern, i));
  }
  Value key = zxv_units_from(units, (unsigned)size);
  free(units);
  return zx_join(zx_text(flags), "b:", key);
}

static Value join_parts(int binary, Value parts) {
  if (!binary) {
    for (size_t i = 0; i < (size_t)zx_length(parts); i++) {
      Value part = zx_get(parts, i);
      if (!zxv_is_string(part)) {
        py_throw_val("TypeError",
                     zx_join("sequence item ", zx_text(i), ": expected str instance, ",
                             py_type_name(part), " found"));
      }
    }
    return zxv_join_items(parts, zx(""));
  }
  size_t count = (size_t)zx_length(parts), size = 0;
  for (size_t i = 0; i < count; i++) {
    Value part = py_contiguous_bytes(zx_get(parts, i));
    if (!py_is_bytes(part)) {
      py_throw_val("TypeError", zx_join("sequence item ", zx_text(i),
                                        ": expected a bytes-like object, ",
                                        py_type_name(part), " found"));
    }
    zx_set(parts, i, part);
    size += (size_t)zx_length(part);
  }
  Value out = zxv_new_bytes(zx(size));
  size_t offset = 0;
  for (size_t i = 0; i < count; i++) {
    Value part = zx_get(parts, i);
    size_t length = (size_t)zx_length(part);
    for (size_t j = 0; j < length; j++) {
      zx_set(out, offset++, zx_get(part, j));
    }
  }
  return out;
}

static ZxRegex *compile_pattern(zx_value pattern, int flags) {
  int options = ZX_REGEX_LOOKAROUND |
                (flags & RE_IGNORECASE ? ZX_REGEX_IGNORECASE : 0) |
                (flags & RE_MULTILINE ? ZX_REGEX_MULTILINE : 0) |
                (flags & RE_DOTALL ? ZX_REGEX_DOTALL : 0) |
                (flags & RE_VERBOSE ? ZX_REGEX_VERBOSE : 0);
  if (zxv_is_string(pattern)) {
    options |= ZX_REGEX_UTF8;
    if (!(flags & RE_ASCII)) {
      options |= ZX_REGEX_UNICODE_CLASSES | ZX_REGEX_SEPARATOR_SPACE;
    }
  }
  size_t length;
  char *bytes = pattern_data(pattern, &length);
  ZxRegexError error;
  ZxRegex *prog = zx_regex_compile(bytes, length, options, &error);
  free(bytes);
  if (!prog) {
    py_throw(error == ZX_REGEX_NO_MEMORY ? "RuntimeError" : "PatternError",
             pattern_error_message(error));
  }
  return prog;
}

static void finish_search(ZxRegex *prog, char *str, ZxRegexError error) {
  zx_regex_free(prog);
  free(str);
  if (error != ZX_REGEX_OK) {
    py_throw("RuntimeError", pattern_error_message(error));
  }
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

/* Match spans use Python character offsets. Convert only at the string storage
 * boundary and preserve lone surrogates from the original subject. */
static Value group_text(Value match, int index, Value missing) {
  int start = (int)zx_number(zx_get(zx_get(match, "_starts"), index));
  int end = (int)zx_number(zx_get(zx_get(match, "_ends"), index));
  if (start < 0 || end < 0) {
    return missing;
  }
  Value text = zx_get(match, "string");
  if (!zxv_is_string(text)) {
    Value bytes = py_contiguous_bytes(text);
    /* A bytearray may have shrunk since the match was created. */
    int length = (int)zx_length(bytes);
    if (end > length) {
      end = length;
    }
    if (start > end) {
      start = end;
    }
    Value result = zxv_new_bytes(zx(end - start));
    for (int i = start; i < end; i++) {
      zx_set(result, i - start, zx_get(bytes, i));
    }
    return result;
  }
  if (!zx_truth(zx_get(match, "_wide"))) {
    return zxv_units(text, start, end - start);
  }
  size_t at = 0;
  for (int i = 0; i < start; i++) {
    py_string_point(text, &at);
  }
  size_t first = at;
  for (int i = start; i < end; i++) {
    py_string_point(text, &at);
  }
  return zxv_units(text, first, at - first);
}

static zx_value match_group(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  if (n <= 1) {
    int index = n ? resolve_group_index(self, zx_get(args, 0)) : 0;
    return group_text(self, index, zx_null());
  }
  Value tuple = zx_array();
  for (size_t i = 0; i < n; i++) {
    int index = resolve_group_index(self, zx_get(args, i));
    zxv_append(tuple, group_text(self, index, zx_null()));
  }
  return py_tuple_from_array(tuple);
}

static zx_value match_groups(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  Value def = py_arg(args, n, 0, kw, "default", zx_null());
  int count = (int)zx_number(zx_get(self, "_ngroups"));
  Value out = zx_array();
  for (int i = 1; i <= count; i++) {
    zxv_append(out, group_text(self, i, def));
  }
  return py_tuple_from_array(out);
}

static zx_value match_groupdict(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  Value def = py_arg(args, n, 0, kw, "default", zx_null());
  Value map = zx_get(self, "_groupindex");
  Value keys = zxv_keys(map);
  Value dict = zxv_object();
  for (size_t i = 0; i < (size_t)zxv_length(keys); i++) {
    Value name = zx_get(keys, i);
    int index = (int)zx_number(zx_get(map, name));
    zx_set(dict, name, group_text(self, index, def));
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
  return zx_join("<re.Match object; span=(", zx_text(s), ", ", zx_text(e),
                 "), match=", py_literal_repr(text), ">");
}

static Value match_expand(Value self, Value args);

typedef struct {
  size_t chars, start, end, first_byte, end_byte;
} SearchBounds;

static SearchBounds search_bounds(int binary, const char *str, size_t len, Value args,
                                  size_t n, Value kw) {
  size_t chars = binary ? len : utf8_to_cp_index(str, len);
  double pos = zx_number(py_arg(args, n, 1, kw, "pos", zx(0)));
  double end = zx_number(py_arg(args, n, 2, kw, "endpos", zx(chars)));
  size_t start = pos < 0 ? 0 : pos > chars ? chars : (size_t)pos;
  size_t stop = end < 0 ? 0 : end > chars ? chars : (size_t)end;
  if (binary) {
    return (SearchBounds){chars, start, stop, start, stop};
  }
  return (SearchBounds){chars, start, stop, cp_to_byte_index(str, len, start),
                        stop == chars ? len : cp_to_byte_index(str, len, stop)};
}

/* A zero-width match must advance by a complete character, including at the
 * last boundary, where the next search should terminate. */
static size_t after_match(int binary, const char *str, size_t len,
                          const ZxRegexMatch *st) {
  size_t end = (size_t)st->end[0];
  if (st->start[0] != st->end[0]) {
    return end;
  }
  return binary || end == len ? end + 1
                              : end + cp_to_byte_index(str + end, len - end, 1);
}

static zx_value build_match_object(const ZxRegex *prog, zx_value pattern_obj,
                                   zx_value str_obj, const char *utf8,
                                   const ZxRegexMatch *st, zx_value gindex,
                                   SearchBounds bounds) {
  int binary = !zxv_is_string(str_obj);
  zx_value starts = zxv_array();
  zx_value ends = zxv_array();
  for (int i = 0; i <= prog->group_count; i++) {
    int s_cp = binary || st->start[i] < 0
                   ? st->start[i]
                   : (int)utf8_to_cp_index(utf8, (size_t)st->start[i]);
    int e_cp = binary || st->end[i] < 0
                   ? st->end[i]
                   : (int)utf8_to_cp_index(utf8, (size_t)st->end[i]);
    zxv_set(starts, zxv_number((double)i), zxv_number((double)s_cp));
    zxv_set(ends, zxv_number((double)i), zxv_number((double)e_cp));
  }
  zx_value m = zxv_record("string", str_obj, "re", pattern_obj, "pos",
                          zxv_number(bounds.start), "endpos", zxv_number(bounds.end),
                          "_starts", starts, "_ends", ends, "_ngroups",
                          zxv_number((double)prog->group_count), "_groupindex", gindex);
  zx_set(m, "_wide", zx_bool(!binary && bounds.chars != (size_t)zxv_length(str_obj)));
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
  size_t str_len = 0;
  int binary = check_subject(self, str_val);
  int flags = (int)zxv_as_number(zxv_get(self, zxv_string("flags")));
  ZxRegex *prog = compile_pattern(zxv_get(self, zxv_string("pattern")), flags);
  char *str = pattern_data(str_val, &str_len);

  SearchBounds bounds = search_bounds(binary, str, str_len, args, n, kw);
  ZxRegexMatch st = {0};
  int found = zx_regex_search(prog, str, bounds.end_byte, bounds.first_byte, anchored,
                              fullmatch, &st);
  Value res = found ? build_match_object(prog, self, str_val, str, &st,
                                         zx_get(self, "groupindex"), bounds)
                    : zx_null();
  finish_search(prog, str, st.error);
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
  size_t str_len = 0;
  int binary = check_subject(self, str_val);
  int flags = (int)zxv_as_number(zxv_get(self, zxv_string("flags")));
  ZxRegex *prog = compile_pattern(zxv_get(self, zxv_string("pattern")), flags);
  char *str = pattern_data(str_val, &str_len);

  zx_value out = zxv_array();
  SearchBounds bounds = search_bounds(binary, str, str_len, args, n, kw);
  str_len = bounds.end_byte;
  size_t pos = bounds.first_byte, count = 0;
  ZxRegexMatch st = {0};
  while (pos <= str_len && zx_regex_search(prog, str, str_len, pos, 0, 0, &st)) {
    if (prog->group_count == 0) {
      zxv_set(out, zxv_number((double)count++),
              piece(binary, str + st.start[0], (size_t)(st.end[0] - st.start[0])));
    } else if (prog->group_count == 1) {
      zx_value v = (st.start[1] < 0) ? piece(binary, "", 0)
                                     : piece(binary, str + st.start[1],
                                             (size_t)(st.end[1] - st.start[1]));
      zxv_set(out, zxv_number((double)count++), v);
    } else {
      zx_value tup = zxv_array();
      for (int g = 1; g <= prog->group_count; g++) {
        zx_value v = (st.start[g] < 0) ? piece(binary, "", 0)
                                       : piece(binary, str + st.start[g],
                                               (size_t)(st.end[g] - st.start[g]));
        zxv_set(tup, zxv_number((double)(g - 1)), v);
      }
      zxv_set(out, zxv_number((double)count++), py_tuple_from_array(tup));
    }
    pos = after_match(binary, str, str_len, &st);
  }
  finish_search(prog, str, st.error);
  return out;
}

static zx_value pat_finditer(zx_value self, zx_value args) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  zx_value str_val = py_require_arg(args, n, 0, kw, "string");
  size_t str_len = 0;
  int binary = check_subject(self, str_val);
  int flags = (int)zxv_as_number(zxv_get(self, zxv_string("flags")));
  ZxRegex *prog = compile_pattern(zxv_get(self, zxv_string("pattern")), flags);
  char *str = pattern_data(str_val, &str_len);

  zx_value gindex = zxv_get(self, zxv_string("groupindex"));
  zx_value out = zxv_array();
  SearchBounds bounds = search_bounds(binary, str, str_len, args, n, kw);
  str_len = bounds.end_byte;
  size_t pos = bounds.first_byte, count = 0;
  ZxRegexMatch st = {0};
  while (pos <= str_len && zx_regex_search(prog, str, str_len, pos, 0, 0, &st)) {
    zxv_set(out, zxv_number((double)count++),
            build_match_object(prog, self, str_val, str, &st, gindex, bounds));
    pos = after_match(binary, str, str_len, &st);
  }
  finish_search(prog, str, st.error);
  return out;
}

static int replacement_group(const char *name, size_t size, Value names, int groups) {
  if (!size) {
    py_throw("PatternError", "missing group name");
  }
  int group = 0;
  for (size_t i = 0; i < size; i++) {
    if (name[i] < '0' || name[i] > '9') {
      Value key = py_str_n(name, size);
      Value index = zx_get(names, key);
      if (!zxv_is_number(index)) {
        py_throw_val("IndexError", zx_join("unknown group name '", key, "'"));
      }
      return (int)zx_number(index);
    }
    if (group <= groups) {
      group = group * 10 + name[i] - '0';
    }
  }
  if (group > groups) {
    py_throw("PatternError", "invalid group reference");
  }
  return group;
}

static Value expand_replacement(const char *repl, size_t rlen, const char *str,
                                const ZxRegexMatch *st, int ngroups, Value names,
                                int binary) {
  Value parts = zx_array();
  size_t seg = 0;
  for (size_t i = 0; i < rlen; i++) {
    if (repl[i] != '\\' || i + 1 == rlen) {
      continue;
    }
    char next = repl[i + 1];
    size_t end = i + 2;
    int group = -1;
    char ch;
    if (next == 'g' && end < rlen && repl[end] == '<') {
      size_t start = ++end;
      while (end < rlen && repl[end] != '>') {
        end++;
      }
      if (end == rlen) {
        py_throw("PatternError", "missing >, unterminated name");
      }
      group = replacement_group(repl + start, end - start, names, ngroups);
      end++;
    } else if (next >= '1' && next <= '9') {
      if (end < rlen && repl[end] >= '0' && repl[end] <= '9') {
        end++;
      }
      group = replacement_group(repl + i + 1, end - i - 1, names, ngroups);
    } else if (next == 'n' || next == 't' || next == 'r' || next == '\\') {
      ch = next == 'n' ? '\n' : next == 't' ? '\t' : next == 'r' ? '\r' : '\\';
    } else {
      continue;
    }
    if (i > seg) {
      zxv_append(parts, piece(binary, repl + seg, i - seg));
    }
    if (group < 0) {
      zxv_append(parts, piece(binary, &ch, 1));
    } else if (st->start[group] >= 0 && st->end[group] >= 0) {
      zxv_append(parts, piece(binary, str + st->start[group],
                              (size_t)(st->end[group] - st->start[group])));
    }
    seg = end;
    i = end - 1;
  }
  if (rlen > seg) {
    zxv_append(parts, piece(binary, repl + seg, rlen - seg));
  }
  return join_parts(binary, parts);
}

static zx_value pat_sub_impl(zx_value self, zx_value args, int with_count) {
  zx_value kw;
  size_t n = py_split_args(args, &kw);
  zx_value repl_val = py_require_arg(args, n, 0, kw, "repl");
  zx_value str_val = py_require_arg(args, n, 1, kw, "string");
  int max_count = (int)zxv_as_number(py_arg(args, n, 2, kw, "count", zxv_number(0)));
  int is_fn = zxv_equal(zxv_typeof(repl_val), zxv_string("function"));
  size_t str_len = 0, repl_len = 0;
  int binary = check_subject(self, str_val);
  int flags = (int)zxv_as_number(zxv_get(self, zxv_string("flags")));
  ZxRegex *prog = compile_pattern(zxv_get(self, zxv_string("pattern")), flags);
  char *str = pattern_data(str_val, &str_len);
  char *repl = is_fn ? NULL : pattern_data(repl_val, &repl_len);

  zx_value gindex = zxv_get(self, zxv_string("groupindex"));
  zx_value parts = zxv_array();
  size_t idx = 0, pos = 0, last_emit = 0;
  size_t chars = binary ? str_len : is_fn ? utf8_to_cp_index(str, str_len) : 0;
  SearchBounds bounds = {chars, 0, chars, 0, str_len};
  int subs = 0;
  ZxRegexMatch st = {0};
  while (pos <= str_len && (max_count <= 0 || subs < max_count) &&
         zx_regex_search(prog, str, str_len, pos, 0, 0, &st)) {
    if ((size_t)st.start[0] > last_emit) {
      zxv_set(parts, zxv_number((double)idx++),
              piece(binary, str + last_emit, (size_t)st.start[0] - last_emit));
    }
    Value replacement;
    if (is_fn) {
      Value match = build_match_object(prog, self, str_val, str, &st, gindex, bounds);
      replacement = zxv_call1(repl_val, match);
    } else if (binary == zxv_is_string(repl_val)) {
      /* A mismatched literal raises only if it participates in the join. */
      replacement = repl_val;
    } else {
      replacement = expand_replacement(repl, repl_len, str, &st, prog->group_count,
                                       gindex, binary);
    }
    if (!py_absent(replacement)) {
      zx_set(parts, idx++, replacement);
    }
    subs++;
    last_emit = (size_t)st.end[0];
    pos = after_match(binary, str, str_len, &st);
  }
  if (last_emit < str_len) {
    zxv_set(parts, zxv_number((double)idx++),
            piece(binary, str + last_emit, str_len - last_emit));
  }
  free(repl);
  finish_search(prog, str, st.error);
  zx_value out = join_parts(binary, parts);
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
  size_t str_len = 0;
  int binary = check_subject(self, str_val);
  int flags = (int)zxv_as_number(zxv_get(self, zxv_string("flags")));
  ZxRegex *prog = compile_pattern(zxv_get(self, zxv_string("pattern")), flags);
  char *str = pattern_data(str_val, &str_len);

  zx_value out = zxv_array();
  size_t idx = 0, pos = 0, last = 0;
  int splits = 0;
  ZxRegexMatch st = {0};
  while (pos <= str_len && (maxsplit <= 0 || splits < maxsplit) &&
         zx_regex_search(prog, str, str_len, pos, 0, 0, &st)) {
    zxv_set(out, zxv_number((double)idx++),
            piece(binary, str + last, (size_t)st.start[0] - last));
    for (int g = 1; g <= prog->group_count; g++) {
      zx_value gv = (st.start[g] < 0) ? zxv_null()
                                      : piece(binary, str + st.start[g],
                                              (size_t)(st.end[g] - st.start[g]));
      zxv_set(out, zxv_number((double)idx++), gv);
    }
    splits++;
    last = (size_t)st.end[0];
    pos = after_match(binary, str, str_len, &st);
  }
  zxv_set(out, zxv_number((double)idx++), piece(binary, str + last, str_len - last));
  finish_search(prog, str, st.error);
  return out;
}

static Value match_expand(Value self, Value args) {
  size_t n, len;
  int binary = !zxv_is_string(zx_get(self, "string"));
  char *format = pattern_data(zx_get(args, 0), &n);
  char *str = pattern_data(zx_get(self, "string"), &len);
  ZxRegexMatch state;
  int groups = (int)zx_number(zx_get(self, "_ngroups"));
  for (int i = 0; i <= groups; i++) {
    int start = (int)zx_number(zx_get(zx_get(self, "_starts"), i));
    int end = (int)zx_number(zx_get(zx_get(self, "_ends"), i));
    if (binary) {
      if (start >= 0 && (size_t)start > len) {
        start = (int)len;
      }
      if (end >= 0 && (size_t)end > len) {
        end = (int)len;
      }
    }
    state.start[i] =
        binary || start < 0 ? start : (int)cp_to_byte_index(str, len, (size_t)start);
    state.end[i] =
        binary || end < 0 ? end : (int)cp_to_byte_index(str, len, (size_t)end);
  }
  Value result = expand_replacement(format, n, str, &state, groups,
                                    zx_get(self, "_groupindex"), binary);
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
  Value end = py_arg(args, n, 2, kw, "endpos", zx(zx_length(py_contiguous_bytes(str))));
  Value scanner = zx_props("pattern", self, "string", str, "pos", pos, "cursor", pos,
                           "endpos", end);
  zx_set(scanner, "match", zxv_bind(scanner_next, zx_list(scanner, 1)));
  zx_set(scanner, "search", zxv_bind(scanner_next, zx_list(scanner, 0)));
  return scanner;
}

static Value add_note(Value err, Value args) {
  Value note = zx_get(args, 0);
  if (!zxv_is_string(note)) {
    py_throw("TypeError", "note must be a str");
  }
  Value notes = zx_get(err, "__notes__");
  if (py_absent(notes)) {
    notes = zx_array();
    zx_set(err, "__notes__", notes);
  }
  zx_set(notes, zx_length(notes), note);
  return zx_null();
}

static Value with_traceback(Value err, Value args) {
  Value tb = zx_get(args, 0);
  if (!py_absent(tb) && !zx_equal(zx_get(tb, "kind"), zx("traceback"))) {
    py_throw("TypeError", "__traceback__ must be a traceback or None");
  }
  zx_set(err, "__traceback__", py_absent(tb) ? zx_null() : tb);
  return err;
}

static Value pattern_error(Value ctx, Value args) {
  (void)ctx;
  Value msg = zx_get(args, 0), pattern = zx_get(args, 1), pos = zx_get(args, 2);
  Value err = zx_props("kind", "PatternError", "message", msg, "msg", msg, "pattern",
                       py_absent(pattern) ? zx_null() : pattern, "pos",
                       py_absent(pos) ? zx_null() : pos, "lineno", zx_null(), "colno",
                       zx_null());
  if (!py_absent(pos) && !py_absent(pattern)) {
    /* Python indexes bytes directly, and strings by code point. A negative
     * search bound is relative to the end, but colno uses the original pos. */
    int bytes = py_is_bytes(pattern);
    size_t length = (size_t)zx_length(pattern);
    double stop = zx_number(pos);
    if (stop < 0) {
      if (bytes) {
        stop += length;
      } else {
        for (size_t at = 0; at < length; stop++) {
          py_string_point(pattern, &at);
        }
      }
    }
    int line = 1, multiline = 0;
    double last = -1;
    size_t at = 0;
    for (size_t index = 0; at < length; index++) {
      unsigned point = bytes ? (unsigned)zx_number(zx_get(pattern, at++))
                             : py_string_point(pattern, &at);
      if (point == 10) {
        multiline = 1;
        if (index >= stop) {
          break;
        }
        line++;
        last = index;
      }
    }
    double col = zx_number(pos) - last;
    zx_set(err, "lineno", line);
    zx_set(err, "colno", col);
    msg = zx_join(msg, " at position ", zx_text(pos));
    if (multiline) {
      msg = zx_join(msg, " (line ", zx_text(zx(line)), ", column ", zx_text(zx(col)),
                    ")");
    }
  }
  zx_set(err, "message", msg);
  zx_set(err, "args", py_tuple_from_array(zx_list(msg)));
  zx_set(err, "__traceback__", zx_null());
  zx_set(err, "add_note", zxv_bind(add_note, err));
  zx_set(err, "with_traceback", zxv_bind(with_traceback, err));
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

/* RegexFlag values use the SDK's exact integer range. Expose inherited
 * operations on the class so callers can keep using numeric bit masks. */
static int little_endian(Value order) {
  if (py_absent(order) || zx_equal(order, zx("big"))) {
    return 0;
  }
  if (zx_equal(order, zx("little"))) {
    return 1;
  }
  py_throw("ValueError", "byteorder must be either little or big");
}

static Value flag_from_bytes(Value ctx, Value args) {
  (void)ctx;
  Value data = zx_get(args, 0);
  int little = little_endian(zx_get(args, 1));
  if (!py_is_bytes(data) && !zxv_is_array(data)) {
    py_throw("TypeError", "expected a byte sequence");
  }
  double n = 0;
  for (int i = 0; i < zx_length(data); i++) {
    Value byte = zx_get(data, little ? zx_length(data) - 1 - i : i);
    double b = zx_number(byte);
    if (!zxv_is_number(byte) || !(b >= 0 && b <= 255 && floor(b) == b)) {
      py_throw("ValueError", "bytes must be in range(0, 256)");
    }
    n = n * 256 + b;
    if (n > 9007199254740991.0) {
      py_throw("OverflowError", "flag exceeds exact integer range");
    }
  }
  return zxv_number(n);
}

static Value flag_operation(Value op, Value args) {
  Value v = regex_flag(op, args);
  double n = zx_number(v);
  if (!(n >= -9007199254740991.0 && n <= 9007199254740991.0)) {
    py_throw("OverflowError", "flag exceeds exact integer range");
  }
  if (zx_equal(op, zx("as_integer_ratio"))) {
    return py_tuple_from_array(zx_list(v, 1));
  }
  if (zx_equal(op, zx("is_integer"))) {
    return zx_bool(1);
  }
  if (zx_equal(op, zx("denominator"))) {
    return zx(1);
  }
  if (zx_equal(op, zx("imag"))) {
    return zx(0);
  }
  if (zx_equal(op, zx("to_bytes"))) {
    Value size = zx_get(args, 1);
    double len = py_absent(size) ? 1 : zx_number(size);
    if (!(len >= 0 && len <= 16777216 && len == floor(len))) {
      py_throw("ValueError", "invalid byte length");
    }
    int little = little_endian(zx_get(args, 2));
    if (n < 0) {
      py_throw("OverflowError", "cannot convert negative int to unsigned");
    }
    Value bytes = zxv_new_bytes(zxv_number(len));
    for (int i = 0; i < (int)len && n; i++) {
      zx_set(bytes, little ? i : (int)len - 1 - i, zxv_number(fmod(n, 256)));
      n = floor(n / 256);
    }
    if (n) {
      py_throw("OverflowError", "int too big to convert");
    }
    return bytes;
  }
  if (zx_equal(op, zx("bit_length")) || zx_equal(op, zx("bit_count"))) {
    int bits = 0, ones = 0;
    for (n = fabs(n); n; n = floor(n / 2)) {
      bits++;
      ones += (int)fmod(n, 2);
    }
    return zxv_number(zx_equal(op, zx("bit_length")) ? bits : ones);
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
  } else if (!py_is_bytes(pat_val)) {
    py_throw("TypeError", "first argument must be string or compiled pattern");
  } else if (flags & 32) {
    py_throw("ValueError", "cannot use UNICODE flag with a bytes pattern");
  } else if ((flags & RE_ASCII) && (flags & 4)) {
    py_throw("ValueError", "ASCII and LOCALE flags are incompatible");
  }
  Value cache = zx_get(ctx, "cache");
  Value key = pattern_key(pat_val, flags);
  Value cached = zx_get(cache, key);
  if (!py_absent(cached)) {
    return cached;
  }
  ZxRegex *prog = compile_pattern(pat_val, flags);
  zx_value gindex = zxv_object();
  for (int i = 1; i <= prog->group_count; i++) {
    if (prog->group_names[i]) {
      zxv_set(gindex, zxv_string(prog->group_names[i]), zxv_number((double)i));
    }
  }
  zx_value obj =
      zxv_record("pattern", pat_val, "flags", zxv_number((double)flags), "groups",
                 zxv_number((double)prog->group_count), "groupindex", gindex);
  zx_regex_free(prog);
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
  char *s = pattern_data(pat_val, &len);
  char *out = (char *)malloc(len * 2 + 1);
  size_t pos = 0;
  const char *special = "()[]{}?*+-|^$\\.&~# \t\n\r\v\f";
  for (size_t i = 0; i < len; i++) {
    if (s[i] && strchr(special, s[i])) {
      out[pos++] = '\\';
    }
    out[pos++] = s[i];
  }
  zx_value res = piece(!zxv_is_string(pat_val), out, pos);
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
  zxv_export("Pattern", pattern);
  zxv_export("Match", match);
  zxv_export("PatternError", error);
  zxv_export("error", error);
  Value flags = zxv_bind(regex_flag, zx_undefined());
  zx_set(flags, "from_bytes", zxv_bind(flag_from_bytes, zx_null()));
  zx_set(flags, "ASCII", RE_ASCII);
  zx_set(flags, "IGNORECASE", RE_IGNORECASE);
  zx_set(flags, "LOCALE", 4);
  zx_set(flags, "MULTILINE", RE_MULTILINE);
  zx_set(flags, "DOTALL", RE_DOTALL);
  zx_set(flags, "UNICODE", 32);
  zx_set(flags, "VERBOSE", RE_VERBOSE);
  zx_set(flags, "DEBUG", 128);
  zx_set(flags, "NOFLAG", 0);
  zx_set(flags, "A", 256);
  zx_set(flags, "I", 2);
  zx_set(flags, "L", 4);
  zx_set(flags, "M", 8);
  zx_set(flags, "S", 16);
  zx_set(flags, "U", 32);
  zx_set(flags, "X", 64);
  zx_set(flags, "to_bytes", zxv_bind(flag_operation, zx("to_bytes")));
  zx_set(flags, "bit_length", zxv_bind(flag_operation, zx("bit_length")));
  zx_set(flags, "bit_count", zxv_bind(flag_operation, zx("bit_count")));
  zx_set(flags, "as_integer_ratio", zxv_bind(flag_operation, zx("as_integer_ratio")));
  zx_set(flags, "conjugate", zxv_bind(flag_operation, zx("conjugate")));
  zx_set(flags, "is_integer", zxv_bind(flag_operation, zx("is_integer")));
  zx_set(flags, "real", zx_props("__get__", zxv_bind(flag_operation, zx("real"))));
  zx_set(flags, "imag", zx_props("__get__", zxv_bind(flag_operation, zx("imag"))));
  zx_set(flags, "numerator",
         zx_props("__get__", zxv_bind(flag_operation, zx("numerator"))));
  zx_set(flags, "denominator",
         zx_props("__get__", zxv_bind(flag_operation, zx("denominator"))));
  zxv_export("RegexFlag", flags);
  zxv_export("L", zx(4));
  zxv_export("LOCALE", zx(4));
  zxv_export("U", zx(32));
  zxv_export("UNICODE", zx(32));
  zxv_export("compile", zxv_bind(re_compile_fn, state));
  zxv_export("match", zxv_bind(re_top_dispatch, zx_list(0, state)));
  zxv_export("search", zxv_bind(re_top_dispatch, zx_list(1, state)));
  zxv_export("fullmatch", zxv_bind(re_top_dispatch, zx_list(2, state)));
  zxv_export("findall", zxv_bind(re_top_dispatch, zx_list(3, state)));
  zxv_export("sub", zxv_bind(re_top_dispatch, zx_list(4, state)));
  zxv_export("subn", zxv_bind(re_top_dispatch, zx_list(5, state)));
  zxv_export("split", zxv_bind(re_top_dispatch, zx_list(6, state)));
  zxv_export("finditer", zxv_bind(re_top_dispatch, zx_list(7, state)));
  zxv_export("escape", zxv_bind(re_escape, zxv_undefined()));
  zxv_export("purge", zxv_bind(re_purge, state));
  zxv_export("NOFLAG", zxv_number(0));
  zxv_export("I", zxv_number(RE_IGNORECASE));
  zxv_export("IGNORECASE", zxv_number(RE_IGNORECASE));
  zxv_export("M", zxv_number(RE_MULTILINE));
  zxv_export("MULTILINE", zxv_number(RE_MULTILINE));
  zxv_export("S", zxv_number(RE_DOTALL));
  zxv_export("DOTALL", zxv_number(RE_DOTALL));
  zxv_export("X", zxv_number(RE_VERBOSE));
  zxv_export("VERBOSE", zxv_number(RE_VERBOSE));
  zxv_export("A", zxv_number(RE_ASCII));
  zxv_export("ASCII", zxv_number(RE_ASCII));
}
