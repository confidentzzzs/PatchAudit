#!/usr/bin/env python3
"""MCP server: extract function bodies at a given commit (repository resolved from the commits JSON map).

Env: BASE_REPOS_PATH, COMMITS_JSON_PATH, FUNCTION_CODE_DIR, REPO_PATH, INDEX_TIMEOUT, MCP_TRANSPORT, FASTMCP_HOST, FASTMCP_PORT
"""

from mcp.server.fastmcp import FastMCP
from typing import Optional, Dict
import json
import os
import subprocess
import shutil
import re
import ast
from collections import defaultdict
from pathlib import Path

mcp = FastMCP("Function_Extractor")

# ==================== CONFIGURATION ====================
# Base path where repos are stored in author/repo layout (used only when REPO_PATH is not set).
BASE_REPOS_PATH = os.environ.get('BASE_REPOS_PATH', os.path.abspath('repos'))

# JSON file mapping commit hashes -> {author, repo} (e.g. a case's input_commits.json or a global map).
COMMITS_JSON_PATH = os.environ.get('COMMITS_JSON_PATH', os.path.abspath('commits.json'))

# Directory for function indices.
FUNCTION_CODE_DIR = os.environ.get(
    'FUNCTION_CODE_DIR',
    os.path.join(os.path.dirname(os.path.abspath(__file__)), 'function_code_2022')
)

# Global cache for commit mappings (loaded once at startup)
COMMIT_TO_REPO_MAP = {}


def load_commit_mappings(json_path: str) -> Dict[str, Dict[str, str]]:
    """
    Load commit to repo mappings from JSON file
    
    Expected JSON format:
    [
      {
        "author": "Azure",
        "repo": "azure-uamqp-c",
        "base_commit": "12ddb3a31a5a97f55b06fa5d74c59a1d84ad78fe",
        "base_commit_parent": "e8884e55b54bd7af8fe29299e5899720870575c4",
        "later_commit": "399a2e49d99d66702ac1811f7a8cc6ba3ef65293",
        "later_commit_parent": "59d93221a174c39effcce42c131bd7bbf18c1b68"
      }
    ]
    """
    if not os.path.exists(json_path):
        print(f"Warning: Commits JSON file not found at {json_path}")
        return {}
    
    try:
        with open(json_path, 'r') as f:
            data = json.load(f)
        
        commit_map = {}
        
        for entry in data:
            author = entry.get('author')
            repo = entry.get('repo')
            
            if not author or not repo:
                continue
            
            # Map all commits in this entry to the repo
            commit_fields = ['base_commit', 'base_commit_parent', 'later_commit', 'later_commit_parent']
            
            for field in commit_fields:
                commit_hash = entry.get(field)
                if commit_hash:
                    # Store both full hash and 7-char prefix
                    commit_map[commit_hash] = {'author': author, 'repo': repo}
                    commit_map[commit_hash[:7]] = {'author': author, 'repo': repo}
        
        print(f"Loaded {len(commit_map)} commit mappings from {json_path}")
        return commit_map
    
    except Exception as e:
        print(f"Error loading commits JSON: {e}")
        return {}


def find_repo_info(commit_hash: str) -> Optional[Dict[str, str]]:
    """Find repository author and name from commit hash"""
    # Try full hash first
    if commit_hash in COMMIT_TO_REPO_MAP:
        return COMMIT_TO_REPO_MAP[commit_hash]
    
    # Try 7-char prefix
    prefix = commit_hash[:7]
    if prefix in COMMIT_TO_REPO_MAP:
        return COMMIT_TO_REPO_MAP[prefix]
    
    return None


def construct_repo_path(author: str, repo: str) -> str:
    """Construct the repository path; the REPO_PATH env var overrides the author/repo layout."""
    override = os.environ.get("REPO_PATH")
    if override:
        return override
    return os.path.join(BASE_REPOS_PATH, author, repo)


class FunctionIndexer:
    """Indexes all functions in a repository"""
    
    def __init__(self):
        self.index = defaultdict(list)
        self.function_details = {}
        self.supported_extensions = {'.c', '.h', '.cpp', '.hpp', '.cc', '.cxx', '.java', '.py'}
    
    def scan_repository(self, repo_path: str) -> None:
        """Scan repository and build the function index; aborts after INDEX_TIMEOUT seconds (default 150)."""
        import time as _time
        print(f"📂 Scanning repository: {repo_path}")
        _t0 = _time.time(); _tmo = float(os.environ.get("INDEX_TIMEOUT", "150"))
        file_count = 0
        function_count = 0

        for root, dirs, files in os.walk(repo_path):
            if _time.time() - _t0 > _tmo:
                raise TimeoutError(f"index scan exceeded {_tmo}s ({file_count} files) — repo too large, skipping")
            dirs[:] = [d for d in dirs if d not in {'.git', '.svn', 'node_modules', '__pycache__', 'build', 'dist', 'target'}]
            
            for file in files:
                ext = os.path.splitext(file)[1].lower()
                if ext in self.supported_extensions:
                    filepath = os.path.join(root, file)
                    rel_path = os.path.relpath(filepath, repo_path)
                    
                    try:
                        functions = self._scan_file(filepath, ext, rel_path)
                        if functions:
                            file_count += 1
                            function_count += len(functions)
                    except:
                        pass
        
        print(f"✅ Scan complete: {file_count} files, {function_count} functions indexed")
    
    def _scan_file(self, filepath: str, ext: str, rel_path: str) -> list:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
        
        if ext == '.py':
            return self._scan_python(content, rel_path)
        elif ext in {'.c', '.h', '.cpp', '.hpp', '.cc', '.cxx'}:
            return self._scan_c_cpp(content, rel_path)
        elif ext == '.java':
            return self._scan_java(content, rel_path)
        
        return []
    
    def _scan_python(self, content: str, filepath: str) -> list:
        functions = []
        try:
            tree = ast.parse(content)
            lines = content.split('\n')
            
            for node in ast.walk(tree):
                if isinstance(node, ast.FunctionDef):
                    func_name = node.name
                    start_line = node.lineno
                    end_line = node.end_lineno if hasattr(node, 'end_lineno') else node.lineno
                    
                    self.index[func_name].append(filepath)
                    key = (filepath, func_name)
                    self.function_details[key] = {
                        'start_line': start_line,
                        'end_line': end_line,
                        'content': '\n'.join(lines[start_line-1:end_line])
                    }
                    functions.append(func_name)
        except SyntaxError:
            pass
        
        return functions
    
    def _scan_c_cpp(self, content: str, filepath: str) -> list:
        functions = []
        pattern = r'''
            (?:template\s*<[^>]+>\s*)?
            (?:static\s+|inline\s+|virtual\s+|extern\s+|const\s+|constexpr\s+)*
            (?:\w+(?:\s*::\s*\w+)*(?:\s*[*&]+)?(?:\s*<[^>]+>)?\s+)
            (\w+)
            \s*\([^)]*\)
            (?:\s*const)?(?:\s*noexcept)?(?:\s*override)?
            \s*\{
        '''
        
        matches = re.finditer(pattern, content, re.VERBOSE | re.MULTILINE)
        
        for match in matches:
            func_name = match.group(1)
            if func_name in {'if', 'while', 'for', 'switch', 'catch'}:
                continue
            
            start_pos = match.start()
            start_line = content[:start_pos].count('\n') + 1
            
            try:
                func_content = self._extract_braced_content(content, match.end() - 1, start_pos)
                
                if func_content:
                    # Check if function is too large (> 1000 lines)
                    lines = func_content.split('\n')
                    if len(lines) > 1000:
                        # Keep first 1000 lines + truncation notice
                        func_content = '\n'.join(lines[:1000])
                        func_content += "\n\n/* ========================================\n"
                        func_content += f" * WARNING: Function truncated!\n"
                        func_content += f" * Original size: {len(lines)} lines\n"
                        func_content += f" * Showing: 1000 lines\n"
                        func_content += f" * Reason: Function too large\n"
                        func_content += " * ======================================== */\n"
                    
                    end_line = content[:start_pos + len(func_content)].count('\n') + 1
                    
                    self.index[func_name].append(filepath)
                    key = (filepath, func_name)
                    self.function_details[key] = {
                        'start_line': start_line,
                        'end_line': end_line,
                        'content': func_content
                    }
                    functions.append(func_name)
            except Exception as e:
                # Skip functions that fail to parse
                pass
        
        return functions
    
    def _scan_java(self, content: str, filepath: str) -> list:
        functions = []
        pattern = r'''
            (?:public|private|protected)?\s*
            (?:static\s+)?(?:final\s+)?(?:synchronized\s+)?
            (?:abstract\s+)?(?:native\s+)?
            (?:<[^>]+>\s+)?
            (?:\w+(?:\s*<[^>]+>)?(?:\s*\[\s*\])*\s+)
            (\w+)
            \s*\([^)]*\)
            (?:\s+throws\s+[\w\s,<>]+)?
            \s*\{
        '''
        
        matches = re.finditer(pattern, content, re.VERBOSE | re.MULTILINE)
        
        for match in matches:
            func_name = match.group(1)
            start_pos = match.start()
            start_line = content[:start_pos].count('\n') + 1
            
            try:
                func_content = self._extract_braced_content(content, match.end() - 1, start_pos)
                
                if func_content:
                    # Check if function is too large (> 1000 lines)
                    lines = func_content.split('\n')
                    if len(lines) > 1000:
                        # Keep first 1000 lines + truncation notice
                        func_content = '\n'.join(lines[:1000])
                        func_content += "\n\n/* ========================================\n"
                        func_content += f" * WARNING: Function truncated!\n"
                        func_content += f" * Original size: {len(lines)} lines\n"
                        func_content += f" * Showing: 1000 lines\n"
                        func_content += f" * Reason: Function too large\n"
                        func_content += " * ======================================== */\n"
                    
                    end_line = content[:start_pos + len(func_content)].count('\n') + 1
                    
                    self.index[func_name].append(filepath)
                    key = (filepath, func_name)
                    self.function_details[key] = {
                        'start_line': start_line,
                        'end_line': end_line,
                        'content': func_content
                    }
                    functions.append(func_name)
            except Exception as e:
                # Skip functions that fail to parse
                pass
        
        return functions
    
    def _extract_braced_content(self, content: str, start_brace_pos: int, start_pos: int) -> Optional[str]:
        brace_count = 0
        in_string = False
        in_char = False
        escape_next = False
        in_line_comment = False
        in_block_comment = False
        i = start_brace_pos
        max_iterations = len(content) - start_brace_pos  # Prevent infinite loops
        iterations = 0
        
        while i < len(content) and iterations < max_iterations:
            iterations += 1
            char = content[i]
            
            if escape_next:
                escape_next = False
                i += 1
                continue
            
            if char == '\\' and (in_string or in_char):
                escape_next = True
                i += 1
                continue
            
            # Handle comments (skip them for brace counting)
            if not in_string and not in_char:
                if not in_block_comment and not in_line_comment:
                    if i + 1 < len(content) and content[i:i+2] == '//':
                        in_line_comment = True
                        i += 2
                        continue
                    elif i + 1 < len(content) and content[i:i+2] == '/*':
                        in_block_comment = True
                        i += 2
                        continue
                
                if in_line_comment and char == '\n':
                    in_line_comment = False
                    i += 1
                    continue
                
                if in_block_comment and i + 1 < len(content) and content[i:i+2] == '*/':
                    in_block_comment = False
                    i += 2
                    continue
            
            if in_line_comment or in_block_comment:
                i += 1
                continue
            
            # Handle strings and chars
            if char == '"' and not in_char:
                in_string = not in_string
            
            if char == "'" and not in_string:
                in_char = not in_char
            
            # Count braces (only outside strings/chars/comments)
            if not in_string and not in_char:
                if char == '{':
                    brace_count += 1
                elif char == '}':
                    brace_count -= 1
                    if brace_count == 0:
                        return content[start_pos:i+1]
            
            i += 1
        
        # If we didn't find closing brace, return None
        return None
    
    def save_index(self, output_file: str) -> None:
        # Ensure function_code directory exists
        os.makedirs(FUNCTION_CODE_DIR, exist_ok=True)
        
        # Save to function_code directory
        output_path = os.path.join(FUNCTION_CODE_DIR, output_file)
        
        data = {
            'index': dict(self.index),
            'details': {f"{k[0]}::{k[1]}": v for k, v in self.function_details.items()}
        }
        with open(output_path, 'w') as f:
            json.dump(data, f, indent=2)
        print(f"💾 Index saved to {output_path}")


def get_or_create_index(commit_hash: str) -> Optional[dict]:
    """Get existing index or create by scanning repository"""
    
    # Auto-detect repo from commit hash
    repo_info = find_repo_info(commit_hash)
    
    if repo_info is None:
        print(f"✗ Commit '{commit_hash}' not found in mappings")
        return None
    
    author = repo_info['author']
    repo = repo_info['repo']
    hash_prefix = commit_hash[:7]
    index_filename = f'{hash_prefix}_function_index.json'
    os.makedirs(FUNCTION_CODE_DIR, exist_ok=True)
    index_file = os.path.join(FUNCTION_CODE_DIR, index_filename)

    # a pre-built index holds the function bodies and is served without the repository
    if os.path.exists(index_file):
        print(f"📖 Loading existing index: {index_file}")
        try:
            with open(index_file, 'r') as f:
                return json.load(f)
        except Exception as e:
            print(f"⚠️  Error loading index: {e}")

    # cache miss: build the index from the repository
    repo_path = construct_repo_path(author, repo)
    if not os.path.exists(repo_path):
        print(f"✗ Repository path does not exist: {repo_path} (and no pre-built index for {hash_prefix})")
        return None
    print(f"🔄 Checking out commit {hash_prefix} from {author}/{repo}")
    
    success, temp_path = checkout_and_scan(repo_path, commit_hash, index_filename)
    
    if not success:
        return None
    
    # Load the newly created index from function_code directory
    try:
        with open(index_file, 'r') as f:
            return json.load(f)
    except:
        return None


def checkout_and_scan(repo_path: str, commit_hash: str, index_file: str) -> tuple:
    """Checkout commit and scan for functions"""
    import tempfile
    
    try:
        # Create temporary checkout
        temp_dir = tempfile.mkdtemp(prefix=f"func_scan_{commit_hash[:7]}_")
        
        # Clone with shared objects
        result = subprocess.run(
            ['git', 'clone', '--shared', '--no-checkout', repo_path, temp_dir],
            capture_output=True,
            text=True,
            timeout=60
        )
        
        if result.returncode != 0:
            shutil.rmtree(temp_dir, ignore_errors=True)
            print(f"✗ Git clone failed: {result.stderr}")
            return False, None
        
        # Checkout specific commit
        result = subprocess.run(
            ['git', 'checkout', commit_hash],
            cwd=temp_dir,
            capture_output=True,
            text=True,
            timeout=30
        )
        
        if result.returncode != 0:
            shutil.rmtree(temp_dir, ignore_errors=True)
            print(f"✗ Git checkout failed: {result.stderr}")
            return False, None
        
        # Scan repository
        indexer = FunctionIndexer()
        indexer.scan_repository(temp_dir)
        indexer.save_index(index_file)
        
        # Cleanup
        shutil.rmtree(temp_dir, ignore_errors=True)
        
        return True, temp_dir
        
    except Exception as e:
        print(f"✗ Error: {e}")
        return False, None


@mcp.tool(description="Extract function content by function name and commit hash")
def extract_function(
    function_name: str,
    commit_hash: str,
    filepath: Optional[str] = None
) -> str:
    """
    Extract function content (same interface as before)
    
    Args:
        function_name: Function name (REQUIRED)
        commit_hash: Commit hash (REQUIRED, 7+ characters)
        filepath: Optional file path hint
        
    Returns:
        Function code as string
    """
    hash_prefix = commit_hash[:7]
    
    data = get_or_create_index(commit_hash)
    
    if data is None:
        return f"Error: Could not find or index commit '{hash_prefix}'"
    
    if function_name not in data['index']:
        return f"Function '{function_name}' not found in index"
    
    filepaths = data['index'][function_name]
    if not filepaths:
        return f"No files found for function '{function_name}'"
    
    # Handle filepath
    valid_filepath = None
    if filepath and filepath in filepaths:
        valid_filepath = filepath
    elif filepath:
        for fp in filepaths:
            if filepath in fp or fp.endswith(filepath):
                valid_filepath = fp
                break
    
    target_filepath = valid_filepath if valid_filepath else filepaths[0]
    key = f"{target_filepath}::{function_name}"
    
    if key in data['details']:
        return data['details'][key]['content']
    
    return f"Function details not found for '{function_name}' in '{target_filepath}'"


@mcp.tool(description="Extract function with full metadata including file path and line numbers")
def extract_function_with_info(
    function_name: str,
    commit_hash: str,
    filepath: Optional[str] = None
) -> str:
    """
    Extract function with metadata (same interface as before)
    
    Args:
        function_name: Function name (REQUIRED)
        commit_hash: Commit hash (REQUIRED, 7+ characters)
        filepath: Optional file path hint
        
    Returns:
        Formatted string with metadata and content
    """
    hash_prefix = commit_hash[:7]
    
    data = get_or_create_index(commit_hash)
    
    if data is None:
        return f"Error: Could not find or index commit '{hash_prefix}'"
    
    if function_name not in data['index']:
        return f"Function '{function_name}' not found in index"
    
    filepaths = data['index'][function_name]
    if not filepaths:
        return f"No files found for function '{function_name}'"
    
    # Handle filepath
    valid_filepath = None
    if filepath and filepath in filepaths:
        valid_filepath = filepath
    elif filepath:
        for fp in filepaths:
            if filepath in fp or fp.endswith(filepath):
                valid_filepath = fp
                break
    
    target_filepath = valid_filepath if valid_filepath else filepaths[0]
    key = f"{target_filepath}::{function_name}"
    
    if key not in data['details']:
        return f"Function details not found for '{function_name}' in '{target_filepath}'"
    
    details = data['details'][key]
    
    # Format output
    output = []
    output.append("="*80)
    output.append("\nCONTENT:")
    output.append("-"*80)
    output.append(details['content'])
    output.append("-"*80)
    
    return '\n'.join(output)


# ==================== INITIALIZATION ====================

def initialize_server():
    """Initialize server by loading commit mappings"""
    global COMMIT_TO_REPO_MAP
    
    print(f"Initializing Function Extractor MCP Server...")
    print(f"Base repos path: {BASE_REPOS_PATH}")
    print(f"Commits JSON path: {COMMITS_JSON_PATH}")
    print(f"Function code dir: {FUNCTION_CODE_DIR}")
    
    # Ensure function_code directory exists
    os.makedirs(FUNCTION_CODE_DIR, exist_ok=True)
    print(f"✓ Created/verified directory: {FUNCTION_CODE_DIR}")
    
    COMMIT_TO_REPO_MAP = load_commit_mappings(COMMITS_JSON_PATH)
    
    if not COMMIT_TO_REPO_MAP:
        print("WARNING: No commit mappings loaded.")
    
    print(f"Server ready! Loaded {len(COMMIT_TO_REPO_MAP)} commit mappings.")


if __name__ == "__main__":
    initialize_server()
    # MCP_TRANSPORT: stdio (default) or streamable-http / sse for a standalone server, e.g.
    #   MCP_TRANSPORT=streamable-http FASTMCP_PORT=8901 python extract_function_mcp.py
    transport = os.environ.get("MCP_TRANSPORT", "stdio")
    if transport in ("http", "streamable-http", "streamable_http"):
        transport = "streamable-http"
    if transport != "stdio":
        mcp.settings.host = os.environ.get("FASTMCP_HOST", "127.0.0.1")
        mcp.settings.port = int(os.environ.get("FASTMCP_PORT", "8901"))
        print(f"Starting Function_Extractor over {transport} at {mcp.settings.host}:{mcp.settings.port} (endpoint /mcp)")
    mcp.run(transport=transport)