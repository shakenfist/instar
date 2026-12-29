"""Reading a Rust crate as tokens and items, for check-moved-items.py.

Three layers, each of which raises Unreadable rather than guess:

  - tokenise() splits text into tokens and the whitespace between them;
  - read_file() groups the tokens into module-level items;
  - Crate follows `mod` declarations from the root file, and says what a
    path or a word means in a given module.

This is not a Rust front end. It knows the grammar of an item well enough to
find where one ends, and nothing about types, so the method a `.name()` call
reaches is beyond it. check-moved-items.py lists what that leaves unseen.
"""

import bisect
import functools
import posixpath
import re
from typing import NamedTuple


class Unreadable(Exception):
    """The source holds something this module will not guess about."""


class Token(NamedTuple):
    kind: str   # comment, string, char, lifetime, number, word or punct
    text: str
    start: int
    gap: str    # the whitespace before it


TOKEN = re.compile(r'''
    (?P<comment>//[^\n]*)
  | (?P<block>/\*)
  | (?P<string>(?:b|c)?r(?P<hashes>\#*)".*?"(?P=hashes)
              |[bc]?"(?:[^"\\]|\\.)*")
  | (?P<char>b?'(?:\\x[0-9a-fA-F]{2}|\\u\{[0-9a-fA-F_]+\}|\\[^xu\n]|[^\\'\n\t])')
  | (?P<lifetime>'[^\W\d]\w*)
  | (?P<number>0[xob]\w+|\d[\d_]*(?:\.\d[\d_]*|\.(?![.\w]))?(?:[eE][+-]?_*\d[\d_]*)?\w*)
  | (?P<word>(?:r\#)?[^\W\d]\w*)
  | (?P<punct><<=|>>=|\.\.\.|\.\.=|::|->|=>|&&|\|\||==|!=|<=|>=|\+=|-=|\*=|/=|%=|\^=|&=|\|=|<<|\.\.
             |[!\#$%&()*+,\-./:;<=>?@\[\]^{|}~])
''', re.VERBOSE | re.DOTALL)
SPACE = re.compile(r'[ \t\n]*')
BLOCK_EDGE = re.compile(r'/\*|\*/')

# A token that ends in a word character and touches one of these is a prefix
# or suffix this table does not know, not two tokens.
TOUCHING = {'word': '"\'#', 'lifetime': '"\'#', 'number': '"\'#'}


def tokenise(text):
    """Return (tokens, trailing whitespace).

    Joining every gap and token text, then the trailing whitespace, gives the
    input back. `>>` is always two tokens, because it closes two generic lists
    as often as it shifts.
    """
    tokens = []
    at = 0
    while True:
        start = SPACE.match(text, at).end()
        gap = text[at:start]
        if start == len(text):
            return tokens, gap
        match = TOKEN.match(text, start)
        if match is None:
            raise Unreadable(f'line {line_of(text, start)}: cannot read {text[start:start + 20]!r}')
        kind, end = match.lastgroup, match.end()
        if kind == 'block':
            kind, end = 'comment', end_of_block_comment(text, start)
        elif text[end:end + 1] and text[end] in TOUCHING.get(kind, ''):
            raise Unreadable(f'line {line_of(text, start)}: cannot read {text[start:end + 10]!r}')
        elif kind in ('string', 'char') and re.match(r'\w', text[end:end + 1]):
            raise Unreadable(f'line {line_of(text, start)}: a literal with a suffix')
        tokens.append(Token(kind, text[start:end], start, gap))
        at = end


def end_of_block_comment(text, start):
    depth, at = 0, start
    while True:
        edge = BLOCK_EDGE.search(text, at)
        if edge is None:
            raise Unreadable(f'line {line_of(text, start)}: a block comment that never ends')
        depth += 1 if edge.group() == '/*' else -1
        at = edge.end()
        if depth == 0:
            return at


@functools.lru_cache(maxsize=128)
def newlines(text):
    return [match.start() for match in re.finditer('\n', text)]


def line_of(text, offset):
    return bisect.bisect_left(newlines(text), offset) + 1


# A word that cannot start a path. `self`, `super` and `crate` are handled
# where paths are read, because they can.
KEYWORDS = frozenset(
    'as async await break const continue dyn else enum extern false fn for if impl in let loop match mod move mut '
    'pub ref return static struct trait true type unsafe use where while yield _'.split())
PATH_KEYWORDS = frozenset(['self', 'super', 'crate', 'Self'])
DEFINES = frozenset(['fn', 'struct', 'enum', 'union', 'trait', 'type', 'const', 'static', 'mod'])
CLOSERS = {'(': ')', '[': ']', '{': '}'}
FORMAT_ARGUMENT = re.compile(r'(?<!\{)\{([^\W\d]\w*)(?=[:}])')

# The macros whose meaning depends on the file or line they stand in.
PLACE_MACROS = frozenset(['file', 'line', 'column', 'module_path', 'include_str', 'include_bytes'])


class Reference(NamedTuple):
    """A path whose meaning depends on the module it is read in.

    `use` is 'macro' before a `!`, 'loose' for a lone lower-case word, which
    is more often a local variable than an item, and 'strict' otherwise.
    """
    path: tuple
    use: str


class Unit(NamedTuple):
    """One thing compared: a token, or a whole path, which has a reference."""
    text: str
    start: int
    reference: Reference | None = None


class Leaf(NamedTuple):
    """One name a `use` item brings in.

    `name` is '*' for a glob, and `condition` is the text of any `cfg`.
    """
    path: tuple
    name: str
    public: bool
    condition: str
    start: int


class Visibility(NamedTuple):
    """A `pub` or `pub(...)`, and whose it is.

    `name` is '' for the item's own, the name or number of a field, or a
    declaration such as `fn tzset` in an extern block.
    """
    text: str
    name: str
    start: int
    end: int


class Raw:
    """An item, comment or `use` as one file states it, before it has a module."""

    def __init__(self, kind, name, first, last):
        self.kind = kind
        self.name = name
        self.first = first      # offsets into the text
        self.last = last
        self.units = []
        self.references = frozenset()
        self.visibility = {}    # index of the unit it stands before -> Visibility
        self.public = False
        self.attributes = []    # text of each attribute
        self.header = []        # units of the impl a member sits in
        self.header_references = frozenset()
        self.owner = ''         # label of the impl a member sits in
        self.leaves = []        # for `use`
        self.variants = frozenset()
        self.body = None        # (Raw list, inner attributes) of an inline module
        self.space = None       # 'types', 'values' or 'macros', if it defines a name


class FileReader:
    """Splits one file's tokens into Raw items."""

    def __init__(self, text):
        self.text = text
        self.tokens, _ = tokenise(text)
        self.partner = self.match_brackets()
        self.macro_spans = self.find_macros()
        self.attribute_spans = None

    def fail(self, index, message):
        start = self.tokens[index].start if index < len(self.tokens) else len(self.text)
        raise Unreadable(f'line {line_of(self.text, start)}: {message}')

    def match_brackets(self):
        partner, stack = {}, []
        for index, token in enumerate(self.tokens):
            if token.kind != 'punct':
                continue
            if token.text in CLOSERS:
                stack.append(index)
            elif token.text in CLOSERS.values():
                if not stack or CLOSERS[self.tokens[stack[-1]].text] != token.text:
                    self.fail(index, f'unmatched {token.text}')
                partner[stack[-1]] = index
                partner[index] = stack.pop()
        if stack:
            self.fail(stack[-1], f'unmatched {self.tokens[stack[-1]].text}')
        return partner

    def find_macros(self):
        """Return the outermost (first, last) token spans of macro arguments."""
        spans = []
        for index, token in enumerate(self.tokens):
            if token.text != '!' or token.kind != 'punct' or (spans and index < spans[-1][1]):
                continue
            if index == 0 or self.tokens[index - 1].kind != 'word' or self.tokens[index - 1].text in KEYWORDS:
                continue
            at = index + 1
            if self.tokens[index - 1].text == 'macro_rules':
                at += 1
            if self.is_punct(at, '(', '[', '{'):
                spans.append((at, self.partner[at]))
        return spans

    def in_macro(self, index):
        at = bisect.bisect_right(self.macro_spans, (index, len(self.tokens))) - 1
        return at >= 0 and self.macro_spans[at][0] < index < self.macro_spans[at][1]

    def is_punct(self, index, *texts):
        return index < len(self.tokens) and self.tokens[index].kind == 'punct' and self.tokens[index].text in texts

    def is_word(self, index, *texts):
        return (index < len(self.tokens) and self.tokens[index].kind == 'word'
                and (not texts or self.tokens[index].text in texts))

    def is_doc(self, index, inner):
        token = self.tokens[index]
        if token.kind != 'comment':
            return False
        if inner:
            return token.text.startswith(('//!', '/*!'))
        return (token.text.startswith('///') and not token.text.startswith('////')
                or token.text.startswith('/**') and token.text[3:4] not in ('*', '/'))

    def end(self, index):
        return self.tokens[index].start + len(self.tokens[index].text)

    def starts_line(self, index):
        return index == 0 or '\n' in self.tokens[index].gap

    # Items.

    def read(self):
        """Return (Raw list, inner attributes) for the whole file."""
        return self.read_module(0, len(self.tokens))

    def read_module(self, at, stop):
        items, inner = [], []
        pending = []    # (first, last) token spans of module docs
        while at < stop:
            if self.is_doc(at, inner=True):
                if pending and pending[-1][1] == at - 1 and self.tokens[at].gap.count('\n') == 1:
                    pending[-1] = (pending[-1][0], at)
                else:
                    pending.append((at, at))
                at += 1
            elif self.is_punct(at, '#') and self.is_punct(at + 1, '!') and self.is_punct(at + 2, '['):
                last = self.partner[at + 2]
                inner.append(self.attribute(at, last))
                items += self.comments_in(at, last)
                at = last + 1
            elif self.tokens[at].kind == 'comment' and self.inner_follows(at, stop):
                items.append(self.comment(at, at))
                at += 1
            else:
                break
        for first, last in pending:
            items.append(self.comment(first, last, 'module docs'))
        items += self.read_items(at, stop, None)
        return items, inner

    def inner_follows(self, at, stop):
        """True if only comments stand between here and more inner docs or attributes."""
        while at < stop and self.tokens[at].kind == 'comment' and not self.is_doc(at, inner=True):
            at += 1
        return at < stop and (self.is_doc(at, inner=True) or self.is_punct(at, '#') and self.is_punct(at + 1, '!'))

    def read_items(self, at, stop, impl):
        items = []
        while at < stop:
            blocks = []             # comment blocks, split where a blank line follows
            attributes = []
            attached = None         # the first token no blank line can detach
            while at < stop and (self.tokens[at].kind == 'comment' or self.is_punct(at, '#')):
                if self.tokens[at].kind == 'comment':
                    if self.is_doc(at, inner=True):
                        self.fail(at, 'inner documentation after the first item')
                    if self.is_doc(at, inner=False) and attached is None:
                        attached = at
                    if attached is None:
                        if blocks and self.tokens[at].gap.count('\n') <= 1:
                            blocks[-1] = (blocks[-1][0], at)
                        else:
                            blocks.append((at, at))
                    at += 1
                else:
                    if not self.is_punct(at + 1, '['):
                        self.fail(at, 'an attribute in a place this checker does not read')
                    if attached is None:
                        attached = at
                    attributes.append((at, self.partner[at + 1]))
                    at = self.partner[at + 1] + 1
            if at >= stop:
                if attached is not None:
                    self.fail(attached, 'an attribute or doc comment with no item after it')
                items += [self.comment(*block) for block in blocks]
                break
            head = attached if attached is not None else at
            if blocks and self.tokens[head].gap.count('\n') <= 1:
                lead = blocks.pop()[0]
            else:
                lead = head
            items += [self.comment(*block) for block in blocks]
            found, at = self.read_item(lead, at, stop, attributes, impl)
            items += found
        return items

    def comment(self, first, last, kind='comment'):
        text = self.text[self.tokens[first].start:self.end(last)]
        name = next((line.strip() for line in text.split('\n') if re.search(r'\w', line)), text.split('\n')[0])
        raw = Raw(kind, '//!' if kind == 'module docs' else name, self.tokens[first].start, self.end(last))
        # Whether it began its line is not compared here: a comment beside a
        # `use` line stays the same comment when it stands alone.
        raw.units = [Unit(self.comment_text(index), self.tokens[index].start) for index in range(first, last + 1)]
        return raw

    def comments_in(self, first, last):
        """Return an entry for each run of comments between two tokens."""
        runs = []
        for index in range(first, last + 1):
            if self.tokens[index].kind != 'comment':
                continue
            if runs and runs[-1][1] == index - 1 and self.starts_line(index):
                runs[-1] = (runs[-1][0], index)
            else:
                runs.append((index, index))
        return [self.comment(*run) for run in runs]

    def comment_text(self, index):
        """A comment's text without its indentation."""
        token = self.tokens[index]
        if '\n' not in token.text:
            return token.text
        column = token.start - (self.text.rfind('\n', 0, token.start) + 1)
        return re.sub('\n' + ' ' * column, '\n', token.text)

    def attribute(self, first, last):
        """An attribute's text, the same whether it is `#[x]` or `#![x]`."""
        tokens = [token for index, token in enumerate(self.tokens[first:last + 1]) if (index, token.text) != (1, '!')]
        return self.joined(tokens)

    @staticmethod
    def joined(tokens):
        """The tokens' text, with a space only where two words would run together."""
        text = ''
        for token in tokens:
            if token.kind != 'comment':
                spaced = re.search(r'\w$', text) and re.match(r'\w', token.text)
                text += (' ' if spaced else '') + token.text
        return text

    def next_code(self, at):
        while at < len(self.tokens) and self.tokens[at].kind == 'comment':
            at += 1
        return at

    def visibility_end(self, at):
        """Return the token after a visibility at `at`, or `at` if there is none."""
        if not self.is_word(at, 'pub'):
            return at
        if self.is_punct(at + 1, '('):
            restricted = self.is_word(at + 2, 'in') or (
                self.is_word(at + 2, 'crate', 'self', 'super') and self.partner[at + 1] == at + 3)
            if restricted:
                return self.partner[at + 1] + 1
        return at + 1

    def visibility(self, first, stop):
        return self.joined(self.tokens[first:stop])

    def find_end(self, at, stop, enders):
        """Return the token that ends an item: a `;`, or the brace that opens a body."""
        while at < stop:
            if self.is_punct(at, ';') and ';' in enders:
                return at
            if self.is_punct(at, '{') and '{' in enders:
                after = self.partner[at] + 1
                # `Foo<{ N }>` is a const argument. Nothing that follows a
                # body can start with either of these.
                if not self.is_punct(after, '>', ','):
                    return at
            at = self.partner[at] + 1 if self.is_punct(at, '(', '[', '{') else at + 1
        self.fail(stop - 1, 'an item with no end')

    def read_item(self, lead, at, stop, attributes, impl):
        """Read the item whose first token after its attributes is `at`.

        Returns (Raw list, next token). An `impl` gives an entry per member,
        and `use` and `mod` give their comments as entries of their own.
        """
        after = self.visibility_end(at)
        public = self.visibility(at, after)
        word = self.next_code(after)
        while (self.is_word(word, 'const', 'async', 'unsafe', 'safe', 'extern', 'default')
               and self.is_word(self.next_code(word + 1), 'fn', 'const', 'async', 'unsafe', 'extern', 'trait', 'impl',
                                'mod', 'static')
               or self.is_word(word, 'extern') and word + 1 < stop and self.tokens[word + 1].kind == 'string'
               and not self.is_punct(word + 2, '{')):
            word += 2 if self.is_word(word, 'extern') and self.tokens[word + 1].kind == 'string' else 1
        if word >= stop:
            self.fail(at, 'an item with no end')
        keyword = self.tokens[word].text if self.is_word(word) else ''
        name_at = self.next_code(word + 1)
        kind, space, opener = keyword, None, None

        if keyword == 'fn':
            last, space = self.find_end(word, stop, ';{'), 'values'
        elif keyword in ('struct', 'enum', 'trait') or keyword == 'union' and self.is_word(name_at):
            last, space = self.find_end(word, stop, ';{'), 'types'
        elif keyword == 'type':
            last, space = self.find_end(word, stop, ';'), 'types'
        elif keyword in ('const', 'static'):
            last, space = self.find_end(word, stop, ';'), 'values'
            if self.is_word(name_at, 'mut'):
                name_at += 1
        elif keyword == 'impl':
            last = self.find_end(word, stop, '{')
        elif keyword == 'mod':
            last = self.find_end(word, stop, ';{')
        elif keyword == 'use':
            last = self.find_end(word, stop, ';')
        elif keyword == 'extern' and self.is_word(name_at, 'crate'):
            last, kind = self.find_end(word, stop, ';'), 'extern crate'
        elif keyword == 'extern':
            last, kind = self.find_end(word, stop, '{'), 'extern block'
        elif keyword == 'macro_rules' and self.is_punct(word + 1, '!') and self.is_word(word + 2):
            last, kind, space, name_at = self.macro_end(word + 3, stop), 'macro', 'macros', word + 2
        elif keyword and self.macro_call(word):
            last, kind = self.macro_end(self.macro_call(word), stop), 'macro call'
        else:
            self.fail(word, f'an item this checker does not know, at {self.tokens[word].text!r}')
        if impl and kind not in ('fn', 'const', 'type', 'macro call'):
            self.fail(word, f'a {kind} inside an impl')
        if self.is_punct(last, '{'):
            opener, last = last, self.partner[last]
        if last >= stop:
            self.fail(at, 'an item with no end')

        # A comment that follows on the item's last line is about the item.
        end = last
        while end + 1 < stop and self.tokens[end + 1].kind == 'comment' and not self.starts_line(end + 1):
            end += 1

        if kind == 'use':
            raw = Raw(kind, 'use', self.tokens[lead].start, self.end(end))
            raw.public = bool(public)
            raw.attributes = [self.attribute(*span) for span in attributes]
            condition = ''.join(sorted(text for text in raw.attributes if 'cfg' in text))
            raw.leaves = [Leaf(path, name, raw.public, condition, start)
                          for path, name, start in self.use_leaves(word + 1, last)]
            return [raw] + self.comments_in(lead, end), end + 1
        if kind == 'mod':
            if not self.is_word(name_at):
                self.fail(word, 'a module with no name')
            raw = Raw(kind, plain(self.tokens[name_at].text), self.tokens[lead].start, self.end(end))
            raw.public = bool(public)
            if public:
                raw.visibility = {0: Visibility(public, '', self.tokens[at].start, self.tokens[word].start)}
            raw.attributes = [self.attribute(*span) for span in attributes]
            comments = self.comments_in(lead, opener or last)
            if opener:
                raw.body = self.read_module(opener + 1, last)
            comments += self.comments_in(last + 1, end)
            return [raw] + comments, end + 1
        if kind == 'impl':
            return self.read_impl(lead, at, word, opener, last, end), end + 1

        if kind == 'macro call':
            name = ''.join(token.text for token in self.tokens[word:self.macro_call(word)])
        elif kind == 'extern block':
            name = 'extern ' + ''.join(token.text for token in self.tokens[word + 1:opener])
        elif kind == 'extern crate':
            name = 'extern crate ' + self.tokens[name_at + 1].text
        elif self.is_word(name_at):
            name = plain(self.tokens[name_at].text)
        else:
            self.fail(word, f'a {kind} with no name')
        raw = Raw(kind, name, self.tokens[lead].start, self.end(end))
        raw.space = space if name != '_' else None
        raw.public = bool(public)
        # A visibility inside a struct, union or extern block belongs to a
        # field or a declaration. Anywhere else it is compared like any token.
        fields = (word, last) if kind in ('struct', 'union', 'extern block') else (at, after - 1)
        raw.units, raw.references, raw.visibility = self.units(lead, end, (at, after), fields)
        if kind == 'enum' and opener:
            raw.variants = self.variants(opener, last)
        raw.attributes = [self.attribute(*span) for span in attributes]
        return [raw], end + 1

    def macro_call(self, at):
        """Return the token that opens a macro's arguments, if `at` starts a call."""
        while self.is_word(at) and self.is_punct(at + 1, '::'):
            at += 2
        if self.is_word(at) and self.is_punct(at + 1, '!') and self.is_punct(at + 2, '(', '[', '{'):
            return at + 2
        return None

    def macro_end(self, at, stop):
        if not self.is_punct(at, '(', '[', '{'):
            self.fail(at, 'a macro with no body')
        if self.is_punct(at, '{'):
            return at
        if not self.is_punct(self.partner[at] + 1, ';') or self.partner[at] + 1 >= stop:
            self.fail(at, 'a macro with no end')
        return self.partner[at] + 1

    def variants(self, opener, last):
        names, at, fresh = set(), opener + 1, True
        while at < last:
            if fresh and self.is_punct(at, '#'):
                at = self.partner[at + 1] + 1
                continue
            if fresh and self.is_word(at):
                names.add(plain(self.tokens[at].text))
            if self.tokens[at].kind != 'comment':
                fresh = self.is_punct(at, ',')
            at = self.partner[at] + 1 if self.is_punct(at, '(', '[', '{') else at + 1
        return frozenset(names)

    def read_impl(self, lead, at, word, opener, last, end):
        label, trait = self.impl_label(word, opener)
        items = []
        attributes_from = next((index for index in range(lead, at) if self.is_punct(index, '#')), at)
        # The comments above and beside an impl are entries of their own, as
        # splitting one impl in two repeats its header but not its comments.
        header, references, _ = self.units(attributes_from, opener - 1)
        header = [unit for unit in header if not unit.text.lstrip('\n').startswith(('//', '/*'))]
        items += self.comments_in(lead, opener)
        members = self.read_items(opener + 1, last, label)
        items += self.comments_in(last + 1, end)
        if trait or not any(member.kind != 'comment' for member in members):
            raw = Raw('impl', label, self.tokens[lead].start, self.end(opener))
            raw.units, raw.references = header, references
            items.append(raw)
        for member in members:
            if member.kind != 'comment':
                member.header, member.header_references, member.owner = header, references, label
                member.space = None
            items.append(member)
        return items

    def impl_label(self, word, opener):
        """Return (label, whether it implements a trait) for an impl header."""
        at, depth, split = word + 1, 0, None
        if self.is_punct(at, '<'):
            while True:
                depth += self.is_punct(at, '<') - self.is_punct(at, '>')
                at += 1
                if depth == 0:
                    break
                if at >= opener:
                    self.fail(word, 'an impl whose generics never end')
        first, stop = at, opener
        while at < stop:
            if self.is_punct(at, '(', '[', '{'):
                at = self.partner[at]
            elif self.is_word(at, 'for') and not self.is_punct(at + 1, '<'):
                split = at
            elif self.is_word(at, 'where'):
                stop = at
            at += 1

        if split is None:
            return self.joined(self.tokens[first:stop]), False
        implementor, trait = self.joined(self.tokens[split + 1:stop]), self.joined(self.tokens[first:split])
        return f'<{implementor} as {trait}>', True

    def use_leaves(self, at, stop):
        """Return the sorted (path, bound name, offset) of each name in a `use` tree."""
        leaves = []

        def tree(at, stop, prefix):
            path, separated = list(prefix), bool(prefix)
            start = self.tokens[at].start
            while at < stop:
                if self.tokens[at].kind == 'comment':
                    at += 1
                elif self.is_punct(at, '::') and not separated:
                    if not path:
                        path.append('')
                    at, separated = at + 1, True
                elif self.is_punct(at, '*') and separated:
                    leaves.append((tuple(path), '*', self.tokens[at].start))
                    return at + 1
                elif self.is_punct(at, '{') and (separated or not path):
                    inner, last = at + 1, self.partner[at]
                    while inner < last:
                        inner = tree(inner, last, path)
                        while inner < last and self.tokens[inner].kind == 'comment':
                            inner += 1
                        if inner < last and not self.is_punct(inner, ','):
                            self.fail(inner, 'a use this checker cannot read')
                        inner += 1
                        while inner < last and self.tokens[inner].kind == 'comment':
                            inner += 1
                    return last + 1
                elif self.is_word(at, 'as') and self.is_word(at + 1) and not separated:
                    leaves.append((tuple(path), plain(self.tokens[at + 1].text), start))
                    return at + 2
                elif self.is_word(at) and (separated or not path):
                    text = plain(self.tokens[at].text)
                    # `use a::{self}` names `a`, where `use self::a` starts here.
                    if text != 'self' or not path:
                        path.append(text)
                    at, separated = at + 1, False
                elif self.is_punct(at, ','):
                    break
                else:
                    self.fail(at, 'a use this checker cannot read')
            if separated or not path:
                self.fail(at - 1, 'a use this checker cannot read')
            leaves.append((tuple(path), path[-1], start))
            return at

        if tree(at, stop, []) != stop:
            self.fail(at, 'a use this checker cannot read')
        return sorted(leaves, key=lambda leaf: (leaf[1], leaf[0]))

    # Units.

    def drops_comma(self, at):
        """True if the comma at `at` is one rustfmt adds when it wraps a list.

        Not inside a macro's arguments, where the macro may see it, and not
        in `(x,)`, where it is what makes the tuple.
        """
        closer = self.next_code(at + 1)
        if not self.is_punct(closer, ')', ']', '}', '>') or self.in_macro(at):
            return False
        if not self.is_punct(closer, ')'):
            return True
        opener = self.partner[closer]
        before = self.tokens[opener - 1] if opener else None
        if before is not None and not self.tokens[opener].gap and (
                before.kind == 'word' and (before.text not in KEYWORDS or before.text == 'fn')
                or before.kind == 'punct' and before.text in ('>', ')', ']', '?')):
            return True
        # A tuple. Commas inside `<...>` are not its own, and mistaking
        # `a < b, c` for one of those only means keeping the comma.
        commas, depth, index = 0, 0, opener + 1
        while index < at:
            depth = max(0, depth + self.is_punct(index, '<') - self.is_punct(index, '>'))
            commas += self.is_punct(index, ',') and depth == 0
            index = self.partner[index] + 1 if self.is_punct(index, '(', '[', '{') else index + 1
        return commas > 0

    def units(self, first, last, leading=(0, 0), fields=(0, -1)):
        """Return (units, references, visibility) for a span of tokens.

        `leading` is the token span of the item's own visibility, and
        `fields` the span in which any other visibility is a field's.
        """
        units, references, visibility = [], set(), {}
        at = first
        while at <= last:
            token = self.tokens[at]
            if token.kind == 'comment':
                own_line = '\n' if self.starts_line(at) else ''
                units.append(Unit(own_line + self.comment_text(at), token.start))
                at += 1
            elif token.kind == 'word' and token.text == 'pub' and (
                    at == leading[0] < leading[1]
                    or fields[0] <= at <= fields[1] and not self.in_macro(at) and not self.in_attribute(at)):
                after = self.visibility_end(at)
                if self.is_word(after, 'pub'):
                    self.fail(after, 'two visibilities')
                name = '' if at == leading[0] else self.field_name(at, after)
                visibility[len(units)] = Visibility(self.visibility(at, after), name, token.start,
                                                    self.tokens[after].start)
                at = after
            elif token.kind == 'word':
                at = self.word_units(at, last, units, references)
            elif token.text == ',' and self.drops_comma(at):
                at += 1
            else:
                text = token.text
                # `> >` is not a shift. A wrapped list's comma may have been
                # dropped from between two of them, which is not this.
                if text == '>' and token.gap and self.is_punct(at - 1, '>'):
                    text = ' >'
                units.append(Unit(text, token.start))
                if token.kind == 'string':
                    for name in FORMAT_ARGUMENT.findall(token.text):
                        references.add(Reference((name,), 'loose' if name[0].islower() or name[0] == '_' else 'strict'))
                at += 1
        return units, frozenset(references), visibility

    def field_name(self, at, after):
        """Name what the visibility at `at`, which is not the item's own, belongs to."""
        opener = max(opener for opener, closer in self.partner.items() if opener < at < closer)
        if self.is_punct(opener, '{'):
            if self.is_punct(after + 1, ':'):
                return plain(self.tokens[after].text)
            name = next(index for index in range(after, self.partner[opener])
                        if self.defines(index) and not self.is_word(index, 'mut', 'fn'))
            return self.joined(self.tokens[name - 1:name + 1])
        index, position, depth = opener + 1, 0, 0
        while index < at:
            depth = max(0, depth + self.is_punct(index, '<') - self.is_punct(index, '>'))
            position += self.is_punct(index, ',') and depth == 0
            index = self.partner[index] + 1 if self.is_punct(index, '(', '[', '{') else index + 1
        return str(position)

    def in_attribute(self, at):
        """True if `at` is inside `#[...]`."""
        if self.attribute_spans is None:
            self.attribute_spans = [(index, self.partner[index + 1]) for index in range(len(self.tokens))
                                    if self.is_punct(index, '#') and self.is_punct(index + 1, '[')]
        return any(first < at < last for first, last in self.attribute_spans)

    def word_units(self, at, last, units, references):
        """Add the path or word at `at`, and return the token after it."""
        token = self.tokens[at]
        macro = self.in_macro(at)
        if token.text == 'mod' and (
                self.is_word(at + 1) and self.is_punct(at + 2, ';') or self.is_punct(at + 1, '$')):
            self.fail(at, 'a module declared inside another item, whose file this checker would not read')
        if token.text == 'use' and not macro and (
                at == 0 or self.is_punct(at - 1, '{', '}', ';', ']') or self.tokens[at - 1].kind == 'comment'):
            stop = self.find_end(at, last + 1, ';')
            units.append(Unit('use', token.start))
            for path, name, start in self.use_leaves(at + 1, stop):
                reference = Reference(path, 'strict')
                references.add(reference)
                units.append(Unit('::'.join(path), start, reference))
                units.append(Unit(f'as {name}' if name != path[-1] else ',', start))
            for index in range(at + 1, stop):
                if self.tokens[index].kind == 'comment':
                    units.append(Unit(self.comment_text(index), self.tokens[index].start))
            units.append(Unit(';', self.tokens[stop].start))
            return stop + 1

        before = self.tokens[at - 1].text if at else ''
        leading = ''
        if before == '::' and not (at > 1 and (self.tokens[at - 2].kind == 'word' or self.is_punct(at - 2, '>'))):
            leading = '::'
        stop = at + 1
        if token.text not in KEYWORDS:
            while self.is_punct(stop, '::') and self.is_word(stop + 1):
                stop += 2
        segments = tuple(plain(part.text) for part in self.tokens[at:stop:2])
        text = '::'.join(part.text for part in self.tokens[at:stop:2])
        reference = None
        if token.text in KEYWORDS or before in ('.', '$') or before == '::' and not leading:
            pass
        elif segments[0] in PATH_KEYWORDS and (len(segments) == 1 or segments[0] == 'Self'):
            pass
        elif leading:
            pass
        elif len(segments) == 1 and (self.is_punct(stop, ':') or self.defines(at)):
            pass
        else:
            if self.is_punct(stop, '!') and self.is_punct(stop + 1, '(', '[', '{'):
                if segments[-1] == 'include':
                    self.fail(at, 'an include!, whose file this checker would not read')
                reference = Reference(segments, 'macro')
            else:
                attribute = before == '[' and at > 1 and self.is_punct(at - 2, '#')
                lone = (len(segments) == 1 and (text[0].islower() or text[0] == '_')
                        and not self.is_punct(stop, '(') and not attribute)
                reference = Reference(segments, 'loose' if lone else 'strict')
            references.add(reference)
        units.append(Unit(text, token.start, reference))
        return stop

    def defines(self, at):
        """True if the word at `at` is the name being defined, not a use of one."""
        if at == 0:
            return False
        if at > 1:
            if self.is_word(at - 1, 'mut') and self.is_word(at - 2, 'static'):
                return True
            if self.is_punct(at - 1, '!') and self.is_word(at - 2, 'macro_rules'):
                return True
            if self.is_word(at - 1, 'const') and self.is_punct(at - 2, '*'):
                return False
        return self.is_word(at - 1, *DEFINES)


def plain(word):
    return word[2:] if word.startswith('r#') else word


# Most files are the same in both revisions, so they are read once.
@functools.lru_cache(maxsize=128)
def read_file(text):
    return FileReader(text).read()


# The crate.

class Entry:
    """A Raw item in its place: a file, a module and the attributes around it."""

    def __init__(self, raw, module, path, text, context):
        self.raw = raw
        self.kind = raw.kind
        self.module = module            # tuple of names, () for the crate root
        self.path = path
        self.text = text
        self.context = context          # sorted attributes of the modules around it
        self.line = line_of(text, raw.first)
        label = f'{raw.owner}::{raw.name}' if raw.owner else raw.name
        self.label = label
        where = '::'.join(('crate',) + module)
        self.full_name = f'//! {where}' if raw.kind == 'module docs' else f'{where}::{label}'

    @property
    def lines(self):
        """The source lines the entry spans, with their numbers."""
        first, last = self.line, line_of(self.text, self.raw.last)
        return list(enumerate(self.text.split('\n')[first - 1:last], first))

    def line_at(self, offset):
        return line_of(self.text, offset)


class Scope:
    def __init__(self):
        self.definitions = {}   # name -> [Entry]
        self.children = {}      # name -> (module, public)
        self.imports = {}       # name -> [Leaf]
        self.globs = []


class Crate:
    """Every item reachable from the root file, and what names mean in it.

    `files` maps each path under the crate's source directory to its text.
    """

    def __init__(self, files, root='main.rs'):
        self.files = files
        self.entries = []
        self.scopes = {}
        self.module_lines = {}      # module -> (visibility, file, line) of its `mod` line
        self.macro_use = set()
        self.module_files = {}      # module -> the file that holds it
        self.reached = set()
        if root not in files:
            raise Unreadable(f'{root}: no such file')
        self.load(root, (), (), '')
        unread = sorted(set(files) - self.reached)
        if unread:
            raise Unreadable(f'{", ".join(unread)}: no `mod` line reaches this, so it is not compiled '
                             f'and its tests do not run')
        self.by_name = {}
        self.module_names = {}
        for entry in self.entries:
            if entry.raw.space:
                self.by_name.setdefault(entry.raw.name, []).append(entry)
        for module in self.scopes:
            if module:
                self.module_names.setdefault(module[-1], []).append(module)
        self.cache = {}

    def load(self, path, module, context, directory):
        """Read one file as `module`. `directory` is where its modules' files live."""
        if path in self.reached:
            raise Unreadable(f'{path}: two `mod` lines declare this file')
        self.reached.add(path)
        text = self.files[path]
        try:
            items, inner = read_file(text)
        except Unreadable as error:
            raise Unreadable(f'{path}: {error}') from None
        self.add(items, inner, path, text, module, context, directory, inline=False)

    def add(self, items, inner, path, text, module, context, directory, inline):
        if module in self.scopes:
            raise Unreadable(f'{path}: module {"::".join(module)} is declared twice')
        context = tuple(sorted(set(context) | set(inner)))
        scope = self.scopes[module] = Scope()
        self.module_files[module] = path
        for raw in items:
            if raw.kind == 'mod':
                self.add_module(raw, path, text, module, context, directory, inline)
                continue
            entry = Entry(raw, module, path, text, context)
            if raw.kind == 'use':
                for leaf in raw.leaves:
                    if leaf.name == '*':
                        scope.globs.append(leaf)
                    else:
                        scope.imports.setdefault(leaf.name, []).append(leaf)
            elif raw.space:
                scope.definitions.setdefault(raw.name, []).append(entry)
            self.entries.append(entry)

    def add_module(self, raw, path, text, module, context, directory, inline):
        where = f'{path}: line {line_of(text, raw.first)}'
        child = module + (raw.name,)
        declared, carried = None, []
        for attribute in raw.attributes:
            named = re.fullmatch(r'#\[path="([^"\\]+)"\]', attribute)
            if named:
                declared = named.group(1)
            elif re.match(r'#\[path\b', attribute) or 'cfg_attr' in attribute and re.search(r'\bpath\b', attribute):
                raise Unreadable(f'{where}: a #[path] this checker cannot read')
            elif attribute == '#[macro_use]':
                self.macro_use.add(child)
            else:
                carried.append(attribute)
        context = tuple(sorted(set(context) | set(carried)))
        self.scopes[module].children[raw.name] = (child, raw.public)
        visibility = raw.visibility[0].text if raw.visibility else ''
        self.module_lines[child] = (visibility, path, line_of(text, raw.first))
        if raw.body is not None:
            if declared:
                raise Unreadable(f'{where}: a #[path] on a module with a body')
            items, inner = raw.body
            self.add(items, inner, path, text, child, context, posixpath.join(directory, raw.name), inline=True)
            return
        if declared:
            # Relative to the file, or, inside an inline module, to where that
            # module's own files would be. What it names is read like a mod.rs.
            base = directory if inline else posixpath.dirname(path)
            target = posixpath.normpath(posixpath.join(base, declared))
            if target not in self.files:
                raise Unreadable(f'{where}: no file {target} for module {raw.name}')
            self.load(target, child, context, posixpath.dirname(target))
            return
        flat = posixpath.join(directory, raw.name + '.rs')
        nested = posixpath.join(directory, raw.name, 'mod.rs')
        present = [target for target in (flat, nested) if target in self.files]
        if len(present) != 1:
            raise Unreadable(f'{where}: module {raw.name} needs exactly one of {flat} and {nested}')
        self.load(present[0], child, context, posixpath.join(directory, raw.name))

    # What a path means. A name is looked up in a space: 'types', 'values' or
    # 'macros', 'any' of them, or 'plain', which is any but a module, as a
    # word by itself never means one. The answer is a set of targets, because
    # two imports under different `cfg`s, or two globs, can supply one name:
    #   ('item', Entry, rest)   an item, and any segments after it
    #   ('module', module)
    #   ('outside', text)       another crate, the prelude, or a local name
    #   ('nowhere', text)       a path into this crate that finds nothing

    def meaning(self, module, reference):
        key = (module, reference)
        if key not in self.cache:
            self.cache[key] = frozenset(self.follow(module, reference.path, self.space_of(reference), frozenset()))
        return self.cache[key]

    @staticmethod
    def space_of(reference):
        return 'macros' if reference.use == 'macro' else 'any' if len(reference.path) > 1 else 'plain'

    def follow(self, module, path, space, seen):
        head, rest = path[0], path[1:]
        if head == '':
            return {('outside', '::'.join(path))}
        if head in ('crate', 'self', 'super'):
            here = () if head == 'crate' else module
            rest = path if head == 'super' else rest
            while rest and rest[0] == 'super':
                if not here:
                    return {('nowhere', '::'.join(path))}
                here, rest = here[:-1], rest[1:]
            return self.walk({('module', here)}, rest, module, space, seen)
        found = self.lookup(module, head, 'types' if rest else space, module, seen)
        if not found:
            return {('outside', '::'.join(path))}
        return self.walk(found, rest, module, space, seen)

    def walk(self, targets, rest, viewer, space, seen):
        reached = set()
        for target in targets:
            if not rest:
                reached.add(target)
            elif target[0] == 'module':
                found = self.lookup(target[1], rest[0], 'types' if rest[1:] else space, viewer, seen)
                if found:
                    reached |= self.walk(found, rest[1:], viewer, space, seen)
                else:
                    reached.add(('nowhere', '::'.join(('crate',) + target[1] + tuple(rest))))
            elif target[0] == 'item':
                reached.add(('item', target[1], target[2] + tuple(rest)))
            else:
                reached.add((target[0], target[1] + '::' + '::'.join(rest)))
        return reached

    def lookup(self, module, name, space, viewer, seen):
        """Return the targets `name` has in `module`, as seen from `viewer`."""
        key = (module, name, space)
        if key in seen:
            return set()
        seen = seen | {key}
        scope = self.scopes[module]
        inside = viewer[:len(module)] == module
        found, certain = set(), False
        if space == 'macros':
            # A macro_rules! is in scope by position rather than by path, so
            # every macro of the name is a candidate.
            found |= {('item', entry, ()) for entry in self.by_name.get(name, ()) if entry.raw.space == 'macros'}
        if name in scope.children and space in ('types', 'any'):
            child, public = scope.children[name]
            if public or inside:
                found.add(('module', child))
                certain = True
        for entry in scope.definitions.get(name, ()):
            if (space in ('any', 'plain') or entry.raw.space == space) and (entry.raw.public or inside):
                found.add(('item', entry, ()))
                certain = certain or not any('cfg' in attribute for attribute in entry.raw.attributes)
        for leaf in scope.imports.get(name, ()):
            if leaf.public or inside:
                targets = {target for target in self.follow(module, leaf.path, space, seen) if target[0] != 'nowhere'}
                if not targets:
                    # It names something in another space, or something this
                    # cannot find at all, which must not pass for no import.
                    everything = self.follow(module, leaf.path, 'any', seen)
                    targets = everything if all(target[0] == 'nowhere' for target in everything) else set()
                found |= targets
                certain = certain or bool(targets) and not leaf.condition
                if leaf.condition and len(scope.imports[name]) > 1:
                    # Which import is under which `cfg` is part of the meaning.
                    found.add(('outside', f'{leaf.condition} {"::".join(leaf.path)}'))
        if certain:
            return found
        for leaf in scope.globs:
            if not (leaf.public or inside):
                continue
            for target in self.follow(module, leaf.path, 'types', seen):
                if target[0] == 'module':
                    found |= self.lookup(target[1], name, space, viewer, seen)
                elif target[0] == 'item' and name in target[1].raw.variants:
                    found.add(('item', target[1], (name,)))
        return found

    def suppliers(self, module, path, space):
        """Yield (module, item, by glob) for each module that only passes on what `path` names.

        A module passes an item on when the path looks a name up there and
        finds it through a `use`. The module the path is written in counts
        only for its globs, since the paths in its other `use` lines are
        looked at for themselves.
        """
        head, rest = path[0], path[1:]
        if head == '':
            return
        if head in ('crate', 'self', 'super'):
            here = () if head == 'crate' else module
            rest = path if head == 'super' else rest
            while rest and rest[0] == 'super':
                here, rest = here[:-1], rest[1:]
            current = {here}
        else:
            within = 'types' if rest else space
            for source, item in self.glob_sources(module, head, within, module, frozenset()):
                yield source, item, True
            current = {target[1] for target in self.lookup(module, head, within, module, frozenset())
                       if target[0] == 'module'}
        while rest:
            name, rest = rest[0], rest[1:]
            found = [(here, target) for here in current
                     for target in self.lookup(here, name, 'types' if rest else space, module, frozenset())]
            for here, target in found:
                if target[0] == 'item' and target[1].module != here:
                    yield here, target[1], False
            current = {target[1] for _, target in found if target[0] == 'module'}

    def glob_sources(self, module, name, space, viewer, seen):
        """Yield (module, item) for each module a glob in `module` gets `name` from, and which imports it."""
        scope = self.scopes[module]
        if module in seen or name in scope.definitions or name in scope.imports or name in scope.children:
            return
        for leaf in scope.globs:
            for target in self.follow(module, leaf.path, 'types', frozenset()):
                if target[0] == 'module':
                    for item in self.lookup(target[1], name, space, viewer, frozenset()):
                        if item[0] == 'item' and item[1].module != target[1]:
                            yield target[1], item[1]
                    yield from self.glob_sources(target[1], name, space, viewer, seen | {module})
