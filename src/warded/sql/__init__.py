"""SQL toolkit built on SQLGlot: guard, bind, qualify, render, dialects, lineage. Owner: WP-2.

All SQL that reaches a backend is *regenerated from the AST* by ``render``; the caller's
original text is never forwarded. That closes parser differentials such as MySQL
executable comments or a newline that one parser reads as an alias.
"""

from warded.sql.bind import bind_sql
from warded.sql.guard import guard_sql
from warded.sql.lineage import column_lineage
from warded.sql.qualify import qualify_columns
from warded.sql.render import paginate, render

__all__ = ["bind_sql", "column_lineage", "guard_sql", "paginate", "qualify_columns", "render"]
