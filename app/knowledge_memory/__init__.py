"""Riddle 1.0 Condition-Checked Semantic Vector Experience Memory.

NOTE: Intentionally placed in ``app/knowledge_memory/`` so it NEVER shadows the
existing ``app/memory.py`` process-memory reclamation module imported by ``app/main.py``.
"""
from app.knowledge_memory.vector_store import VectorExperienceStore

__all__ = ["VectorExperienceStore"]
