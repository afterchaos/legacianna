"""Bounded keyword canonicalization for rule matching; never alters the message."""
import re
from collections import OrderedDict
from functools import lru_cache

LEET_LETTERS = {'a': '[a4@]', 'e': '[e3]', 'i': '[i1]', 'o': '[o0]', 's': '[s5$]', 't': '[t7]'}
LEET = str.maketrans({'0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's'})
TOKEN = re.compile(r'[^\W_]+', re.UNICODE)


class Vocabulary:
    def __init__(self, words):
        self.words = frozenset(words)
        self.max_length = max(map(len, self.words), default=0)
        self.cache = OrderedDict()
        alternatives = [r'[\W_]*'.join(LEET_LETTERS.get(char, re.escape(char)) for char in word)
            for word in sorted(self.words, key=lambda value: (-len(value), value))]
        self.pattern = re.compile(r'(?<!\w)(?:' + '|'.join(alternatives) + r')(?!\w)') if alternatives else None

    def replace_typo(self, match):
        original = match.group()
        token = original.translate(LEET)
        if token in self.words:
            return token
        if len(token) < 4 or len(token) > self.max_length + 1:
            return original
        cached = self.cache.get(token)
        if cached is not None:
            return original if cached == token else cached
        candidates = set()
        if len(token) >= 5:
            for index in range(len(token)):
                candidate = token[:index] + token[index + 1:]
                if len(candidate) >= 4 and candidate in self.words:
                    candidates.add(candidate)
        for index in range(len(token) - 1):
            candidate = token[:index] + token[index + 1] + token[index] + token[index + 2:]
            if candidate in self.words:
                candidates.add(candidate)
        replacement = next(iter(candidates)) if len(candidates) == 1 else token
        self.cache[token] = replacement
        while len(self.cache) > 4096:
            self.cache.popitem(last=False)
        return original if replacement == token else replacement

    def view(self, normalized):
        if self.pattern:
            def replace_exact(match):
                return ''.join(char for char in match.group() if char.isalnum() or char in '@$').translate(LEET)
            normalized = self.pattern.sub(replace_exact, normalized)
        return TOKEN.sub(self.replace_typo, normalized)


@lru_cache(maxsize=8)
def vocabulary(words):
    return Vocabulary(words)
