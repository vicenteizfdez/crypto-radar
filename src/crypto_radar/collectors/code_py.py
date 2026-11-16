"""Colector de código Python: AST de la biblioteca estándar → eventos del motor de reglas.

Análisis puramente estático: el código nunca se importa ni se ejecuta.
"""

from __future__ import annotations

import ast
from collections import Counter

from crypto_radar.engine import Event, EventKind, safe_snippet
from crypto_radar.values import UNKNOWN, Name, Obj, Value

_SIMPLE_STMTS = (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Return, ast.Expr)
# PyCryptodome se distribuye con dos nombres de paquete para la misma API.
_ALIASES = {"Cryptodome": "Crypto"}


def _canonical(module: str) -> str:
    head, _, tail = module.partition(".")
    head = _ALIASES.get(head, head)
    return f"{head}.{tail}" if tail else head


def _constants(tree: ast.AST) -> dict[str, Value]:
    """Nombres asignados una sola vez a un literal (propagación de constantes mínima)."""
    counts: Counter[str] = Counter()
    values: dict[str, Value] = {}
    for node in ast.walk(tree):
        targets: list[ast.expr] = []
        value: ast.expr | None = None
        if isinstance(node, ast.Assign):
            targets, value = list(node.targets), node.value
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            targets, value = [node.target], node.value
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension, ast.NamedExpr)):
            targets = [node.target]
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for arg in [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]:
                counts[arg.arg] += 2  # un parámetro nunca es constante
        for target in targets:
            for sub in ast.walk(target):
                if isinstance(sub, ast.Name):
                    counts[sub.id] += 1
                    simple = isinstance(node, ast.Assign) and len(node.targets) == 1
                    if (
                        simple
                        and sub is target
                        and isinstance(value, ast.Constant)
                        and isinstance(value.value, (str, int, bytes))
                    ):
                        values[sub.id] = _const(value.value)
    return {name: v for name, v in values.items() if counts[name] == 1}


def _const(value: object) -> Value:
    if isinstance(value, bytes):
        return value.decode("latin-1")
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return UNKNOWN


class _Collector(ast.NodeVisitor):
    def __init__(self, source: str, tree: ast.AST) -> None:
        self.lines = source.splitlines()
        self.imports: dict[str, str] = {}
        self.consts = _constants(tree)
        self.events: list[Event] = []
        self._stmt: ast.stmt | None = None
        self._func: str = ""

    # ── resolución de nombres ──

    def _root(self, node: ast.expr) -> str | None:
        while isinstance(node, ast.Attribute):
            node = node.value
        return node.id if isinstance(node, ast.Name) else None

    def _qual(self, node: ast.expr) -> str | None:
        """Nombre cualificado de una cadena `a.b.c`, resolviendo alias de importación."""
        if isinstance(node, ast.Name):
            return self.imports.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            base = self._qual(node.value)
            return f"{base}.{node.attr}" if base else None
        return None

    def _value(self, node: ast.expr | None) -> Value:
        if node is None:
            return UNKNOWN
        if isinstance(node, ast.Constant):
            return _const(node.value)
        if isinstance(node, ast.Name):
            if node.id in self.consts and node.id not in self.imports:
                return self.consts[node.id]
            return Name(self.imports.get(node.id, node.id))
        if isinstance(node, ast.Attribute):
            qual = self._qual(node)
            return Name(qual) if qual else UNKNOWN
        if isinstance(node, ast.Call):
            qual = self._qual(node.func)
            return Name(qual) if qual else UNKNOWN
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return tuple(self._value(e) for e in node.elts)
        if isinstance(node, ast.Dict):
            items = [
                (k.value, self._value(v))
                for k, v in zip(node.keys, node.values, strict=True)
                if isinstance(k, ast.Constant) and isinstance(k.value, str)
            ]
            return Obj(tuple(items))
        return UNKNOWN

    # ── emisión ──

    def _context(self, node: ast.AST) -> str:
        line = getattr(node, "lineno", 1)
        stmt = self._stmt
        if stmt is not None and isinstance(stmt, _SIMPLE_STMTS):
            end = min(stmt.end_lineno or stmt.lineno, stmt.lineno + 4)
            text = "\n".join(self.lines[stmt.lineno - 1 : end])
        else:
            text = self.lines[line - 1] if 0 < line <= len(self.lines) else ""
        return f"{text}\ndef {self._func}" if self._func else text

    def _emit(
        self,
        kind: EventKind,
        name: str,
        node: ast.AST,
        *,
        args: tuple[Value, ...] = (),
        kwargs: dict[str, Value] | None = None,
        owner: str = "",
    ) -> None:
        line = getattr(node, "lineno", 1)
        col = getattr(node, "col_offset", 0)
        snippet = safe_snippet(self.lines[line - 1]) if line <= len(self.lines) else ""
        self.events.append(
            Event(
                kind=kind,
                name=name,
                line=line,
                col=col,
                snippet=snippet,
                context=self._context(node),
                owner=owner,
                args=args,
                kwargs=kwargs or {},
            )
        )

    # ── visitantes ──

    def visit(self, node: ast.AST) -> None:
        if isinstance(node, ast.stmt):
            previous, self._stmt = self._stmt, node
            super().visit(node)
            self._stmt = previous
        else:
            super().visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname:
                self.imports[alias.asname] = _canonical(alias.name)
            else:
                head = alias.name.split(".")[0]
                self.imports[head] = _canonical(head)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.level or not node.module:
            return  # importaciones relativas: código del propio proyecto
        for alias in node.names:
            if alias.name != "*":
                self.imports[alias.asname or alias.name] = _canonical(f"{node.module}.{alias.name}")

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        previous, self._func = self._func, node.name
        self.generic_visit(node)
        self._func = previous

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function

    def visit_Call(self, node: ast.Call) -> None:
        name = self._qual(node.func)
        kwargs = {k.arg: self._value(k.value) for k in node.keywords if k.arg}
        if name:
            args = tuple(self._value(a) for a in node.args if not isinstance(a, ast.Starred))
            self._emit("call", name, node, args=args, kwargs=kwargs)
        for key, value in kwargs.items():
            self._emit("kwarg", key, node, args=(value,), owner=name or "")
        # El nombre llamado ya se ha tratado; solo se desciende si no es una cadena de nombres.
        if name is None:
            self.visit(node.func)
        for arg in node.args:
            self.visit(arg)
        for kw in node.keywords:
            self.visit(kw.value)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        qual = self._qual(node)
        if qual is None:
            self.generic_visit(node)
        elif isinstance(node.ctx, ast.Load) and self._root(node) in self.imports:
            self._emit("ref", qual, node)

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load) and node.id in self.imports:
            self._emit("ref", self.imports[node.id], node)

    def visit_Dict(self, node: ast.Dict) -> None:
        for key, value in zip(node.keys, node.values, strict=True):
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                self._emit("prop", key.value, key, args=(self._value(value),))
        self.generic_visit(node)

    def _assign(self, target: ast.expr, value: ast.expr | None, node: ast.AST) -> None:
        if isinstance(target, (ast.Name, ast.Attribute)):
            text = ast.unparse(target)
            self._emit("assign", text, node, args=(self._value(value),))

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            self._assign(target, node.value, node)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self._assign(node.target, node.value, node)
        self.generic_visit(node)


def collect(source: str) -> list[Event]:
    """Eventos de un fichero Python. Lanza `SyntaxError` si no se puede analizar."""
    tree = ast.parse(source)
    collector = _Collector(source, tree)
    collector.visit(tree)
    return collector.events
