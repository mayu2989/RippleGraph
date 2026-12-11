from .contracts import ContractError

class Registry:
    def __init__(self): self._adapters={}
    def register(self, adapter):
        for lang in adapter.languages:
            if lang in self._adapters: raise ContractError('Duplicate language adapter: '+lang)
        for lang in adapter.languages: self._adapters[lang]=adapter
    def select(self, language): return self._adapters.get(language)
    def capabilities(self):
        return {lang:{'adapter':a.name,'level':a.level} for lang,a in sorted(self._adapters.items())}
