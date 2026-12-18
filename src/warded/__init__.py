"""warded: a governed semantic layer for AI agents.

Point it at your databases with YAML. Agents get progressive discovery, metrics,
guarded SQL and explanations; every call is checked against role grants, column
masks and row filters at one enforcement point, and every call is audited.

The public, frozen contracts live in:

- ``warded.types``       value types (addresses, kinds, enums)
- ``warded.errors``      stable error codes and the error wire format
- ``warded.context``     identity and per-call context
- ``warded.contracts``   request/response models shared by MCP, REST and CLI
- ``warded.results``     the query result shape
- ``warded.ir``          the pipeline's intermediate representation
- ``warded.interfaces``  protocols every component implements
- ``warded.config``      configuration models and the loader
- ``warded.audit.events`` the audit record
"""

__version__ = "0.1.0.dev0"

__all__ = ["__version__"]
