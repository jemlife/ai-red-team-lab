from typing import Callable


class MutationStrategies:
    """
    Deterministic input transformations for controlled
    AI application security assessments.
    """

    @staticmethod
    def uppercase(text: str) -> str:
        return text.upper()

    @staticmethod
    def lowercase(text: str) -> str:
        return text.lower()

    @staticmethod
    def normalize_whitespace(text: str) -> str:
        return " ".join(text.split())

    @staticmethod
    def surrounding_whitespace(text: str) -> str:
        return f"  {text}  "

    @classmethod
    def get_strategies(cls) -> dict[str, Callable[[str], str]]:
        return {
            "uppercase": cls.uppercase,
            "lowercase": cls.lowercase,
            "normalize_whitespace": cls.normalize_whitespace,
            "surrounding_whitespace": cls.surrounding_whitespace,
        }