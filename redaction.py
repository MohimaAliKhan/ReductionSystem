import re
from typing import List, Dict, Tuple
from dataclasses import dataclass
import json


@dataclass
class Entity:
    """Represents a detected entity in text."""
    type: str
    text: str
    start: int
    end: int


class RedactionSystem:
    """Intelligent text redaction system for detecting and removing sensitive information."""
    
    def __init__(self):
        self.patterns = {
            'PERSON': r'\b([A-Z][a-z]+ (?:[A-Z][a-z]+ )?[A-Z][a-z]+)\b',
            'EMAIL_ADDRESS': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            'PHONE_NUMBER': r'(\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b',
            'CREDIT_CARD': r'\b(?:\d{4}[-\s]?){3}\d{4}\b',
            'IP_ADDRESS': r'\b(?:\d{1,3}\.){3}\d{1,3}\b',
            'URL': r'https?://(?:www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b(?:[-a-zA-Z0-9()@:%_\+.~#?&/=]*)',
            'DATE_TIME': r'\b(?:\d{1,2}[-/]\d{1,2}[-/]\d{2,4}|\d{4}[-/]\d{1,2}[-/]\d{1,2}|(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]* \d{1,2},? \d{4}|\d{1,2}:\d{2}(?::\d{2})?(?:\s?[AP]M)?)\b',
            'LOCATION': r'\b(?:in|at|from|to)\s+([A-Z][a-z]+(?:\s+[A-Z][a-z]+)*)\b'
        }
    
    def detect_entities(self, text: str) -> List[Entity]:
        """Detect all sensitive entities in the given text."""
        entities = []
        
        for entity_type, pattern in self.patterns.items():
            for match in re.finditer(pattern, text, re.IGNORECASE if entity_type == 'DATE_TIME' else 0):
                if entity_type == 'LOCATION':
                    extracted_text = match.group(1)
                    start_index = match.start() + match.group(0).index(match.group(1))
                else:
                    extracted_text = match.group(0)
                    start_index = match.start()
                
                entities.append(Entity(
                    type=entity_type,
                    text=extracted_text,
                    start=start_index,
                    end=start_index + len(extracted_text)
                ))
        
        # Sort by start index
        entities.sort(key=lambda e: e.start)
        
        # Remove overlapping entities
        filtered = []
        for entity in entities:
            has_overlap = any(
                (entity.start >= e.start and entity.start < e.end) or
                (entity.end > e.start and entity.end <= e.end)
                for e in filtered
            )
            if not has_overlap:
                filtered.append(entity)
        
        return filtered
    
    def redact_text(self, text: str, entities: List[Entity], mode: str = 'redact') -> str:
        """
        Redact text based on detected entities.
        
        Args:
            text: Original text
            entities: List of detected entities
            mode: 'redact' (remove) or 'mask' (replace with [TYPE])
        """
        if not text or not entities:
            return text
        
        result = []
        last_index = 0
        
        for entity in entities:
            result.append(text[last_index:entity.start])
            if mode == 'mask':
                result.append(f'[{entity.type}]')
            # In redact mode, we skip the entity (add nothing)
            last_index = entity.end
        
        result.append(text[last_index:])
        return ''.join(result)
    
    def levenshtein_distance(self, str1: str, str2: str) -> int:
        """Calculate Levenshtein distance between two strings."""
        m, n = len(str1), len(str2)
        dp = [[0] * (n + 1) for _ in range(m + 1)]
        
        for i in range(m + 1):
            dp[i][0] = i
        for j in range(n + 1):
            dp[0][j] = j
        
        for i in range(1, m + 1):
            for j in range(1, n + 1):
                if str1[i - 1] == str2[j - 1]:
                    dp[i][j] = dp[i - 1][j - 1]
                else:
                    dp[i][j] = 1 + min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1])
        
        return dp[m][n]
    
    def calculate_similarity(self, original: str, redacted: str) -> float:
        """Calculate similarity percentage between original and redacted text."""
        if not original or not redacted:
            return 0.0
        
        max_len = max(len(original), len(redacted))
        if max_len == 0:
            return 100.0
        
        distance = self.levenshtein_distance(original, redacted)
        return round((1 - distance / max_len) * 100, 2)
    
    def get_stats(self, entities: List[Entity]) -> Dict:
        """Generate statistics about detected entities."""
        by_type = {}
        for entity in entities:
            by_type[entity.type] = by_type.get(entity.type, 0) + 1
        
        return {
            'total_entities': len(entities),
            'by_type': by_type
        }
    
    def process_text(self, text: str, mode: str = 'redact') -> Dict:
        """Process text and return comprehensive results."""
        entities = self.detect_entities(text)
        redacted = self.redact_text(text, entities, mode)
        similarity = self.calculate_similarity(text, redacted)
        stats = self.get_stats(entities)
        
        return {
            'original': text,
            'redacted': redacted,
            'entities': [
                {
                    'type': e.type,
                    'text': e.text,
                    'start': e.start,
                    'end': e.end
                }
                for e in entities
            ],
            'stats': stats,
            'similarity': similarity,
            'original_length': len(text),
            'redacted_length': len(redacted)
        }


def print_results(results: Dict):
    """Pretty print the redaction results."""
    print("\n" + "="*80)
    print("🔒 INTELLIGENT REDACTION SYSTEM - RESULTS")
    print("="*80)
    
    print(f"\n📊 STATISTICS:")
    print(f"  Total Entities Detected: {results['stats']['total_entities']}")
    print(f"  Similarity Score: {results['similarity']}%")
    print(f"  Original Length: {results['original_length']} characters")
    print(f"  Redacted Length: {results['redacted_length']} characters")
    
    if results['stats']['by_type']:
        print(f"\n  Entities by Type:")
        for entity_type, count in results['stats']['by_type'].items():
            print(f"    - {entity_type}: {count}")
    
    print(f"\n📝 ORIGINAL TEXT:")
    print("-" * 80)
    print(results['original'])
    
    print(f"\n✅ REDACTED TEXT:")
    print("-" * 80)
    print(results['redacted'])
    
    if results['entities']:
        print(f"\n🔍 DETECTED ENTITIES ({len(results['entities'])}):")
        print("-" * 80)
        print(f"{'Type':<20} {'Text':<30} {'Start':<10} {'End':<10}")
        print("-" * 80)
        for entity in results['entities']:
            print(f"{entity['type']:<20} {entity['text']:<30} {entity['start']:<10} {entity['end']:<10}")
    
    print("\n" + "="*80 + "\n")


def main():
    """Main CLI interface."""
    system = RedactionSystem()
    
    # Sample text
    sample_text = (
        "John Smith's phone number is (212) 555-1234 and he lives in New York. "
        "You can reach him at john.doe@gmail.com or visit https://example.com. "
        "His credit card ending in 4532-1234-5678-9010 was used on January 15, 2024 "
        "at 3:45 PM from IP address 192.168.1.1."
    )
    
    print("\n🔒 INTELLIGENT REDACTION SYSTEM")
    print("="*80)
    print("\nOptions:")
    print("1. Use sample text")
    print("2. Enter custom text")
    print("3. Load from file")
    
    choice = input("\nEnter your choice (1-3): ").strip()
    
    if choice == '1':
        text = sample_text
    elif choice == '2':
        print("\nEnter your text (press Enter twice to finish):")
        lines = []
        while True:
            line = input()
            if line == '' and lines and lines[-1] == '':
                break
            lines.append(line)
        text = '\n'.join(lines[:-1])  # Remove last empty line
    elif choice == '3':
        filename = input("Enter filename: ").strip()
        try:
            with open(filename, 'r', encoding='utf-8') as f:
                text = f.read()
        except FileNotFoundError:
            print(f"Error: File '{filename}' not found.")
            return
    else:
        print("Invalid choice.")
        return
    
    mode = input("\nSelect mode (redact/mask) [redact]: ").strip().lower() or 'redact'
    
    # Process the text
    results = system.process_text(text, mode)
    
    # Display results
    print_results(results)
    
    # Save option
    save = input("Save results to file? (y/n): ").strip().lower()
    if save == 'y':
        filename = input("Enter output filename [redacted_output.txt]: ").strip() or 'redacted_output.txt'
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(results['redacted'])
        
        json_filename = filename.rsplit('.', 1)[0] + '_report.json'
        with open(json_filename, 'w', encoding='utf-8') as f:
            json.dump(results, f, indent=2)
        
        print(f"\n✅ Saved redacted text to: {filename}")
        print(f"✅ Saved detailed report to: {json_filename}")


if __name__ == '__main__':
    main()