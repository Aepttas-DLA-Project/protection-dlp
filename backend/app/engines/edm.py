import csv
import re
import hashlib
from typing import Set, List, Dict
from io import StringIO
from app.models.event import DataClass

class EDMEngine:
    """
    Exact Data Match (EDM) Engine.
    Indexes CSV rows into hashed sliding-window tokens for O(1) exact matching.
    """
    def __init__(self):
        # We store normalized hashes of sensitive cells (or combinations)
        self.exact_hashes: Set[str] = set()
        self.indexed_columns = []
        self.row_count = 0
        
    def _normalize(self, text: str) -> str:
        """
        Normalizes text: lowercases, strips whitespace, removes punctuation.
        """
        if not text:
            return ""
        text = text.lower().strip()
        # Remove non-alphanumeric chars
        return re.sub(r'[^a-z0-9]', '', text)
        
    def _hash(self, text: str) -> str:
        return hashlib.sha256(text.encode('utf-8')).hexdigest()

    def load_csv(self, csv_content: str) -> int:
        """
        Parses a CSV string, normalizes each cell, hashes it, and adds it to the index.
        Returns the number of cells indexed.
        """
        reader = csv.reader(StringIO(csv_content))
        cells_indexed = 0
        
        try:
            headers = next(reader)
            self.indexed_columns = headers
        except StopIteration:
            return 0
            
        for row in reader:
            self.row_count += 1
            for cell in row:
                norm = self._normalize(cell)
                # Ignore very short strings (e.g. single initials, false positive risk)
                if len(norm) > 4:
                    self.exact_hashes.add(self._hash(norm))
                    cells_indexed += 1
                    
        print(f"[\033[96mEDMEngine\033[0m] Indexed {self.row_count} rows ({cells_indexed} hashes) from structured data source.")
        return cells_indexed

    def find_matches(self, text: str) -> List[Dict]:
        """
        Tokenizes the input text and uses a sliding window to check hashes against the EDM index.
        """
        findings = []
        if not text or not self.exact_hashes:
            return findings

        # Basic tokenizer (words)
        words = re.findall(r'[a-zA-Z0-9]+', text.lower())
        if not words:
            return findings
            
        # Sliding window of sizes 1 to 4 (handles multi-word cells like "John Doe")
        max_window = 4
        matched_tokens = set()

        for window_size in range(1, max_window + 1):
            for i in range(len(words) - window_size + 1):
                window_tokens = words[i:i + window_size]
                combined = "".join(window_tokens)
                
                if len(combined) > 4:
                    h = self._hash(combined)
                    if h in self.exact_hashes:
                        # Found a match!
                        matched_val = " ".join(window_tokens)
                        if matched_val not in matched_tokens:
                            matched_tokens.add(matched_val)
                            findings.append({
                                "detector": "EXACT_DATA_MATCH",
                                "rule_id": "EDM-001",
                                "frameworks_violated": ["EDM Database", "IP Protection"],
                                "data_class": DataClass.CRITICAL.value,
                                "match_count": 1,
                                "soc_evidence_preview": matched_val[:15] + "..." if len(matched_val) > 15 else matched_val
                            })
                            
        return findings

edm_engine = EDMEngine()
