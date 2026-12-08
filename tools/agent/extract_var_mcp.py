#!/usr/bin/env python3
"""MCP server: search variable declarations at a given commit (repository resolved from the commits JSON map).

Env: BASE_REPOS_PATH, COMMITS_JSON_PATH, REPO_PATH, MCP_TRANSPORT, FASTMCP_HOST, FASTMCP_PORT
"""

from mcp.server.fastmcp import FastMCP
from typing import Optional
import os
import re
import ast
import subprocess
import tempfile
import shutil
import json
from dataclasses import dataclass
from typing import List, Dict
from pathlib import Path

mcp = FastMCP("Variable_Searcher")

# ==================== CONFIGURATION ====================
# Base path where repos are stored in author/repo layout (used only when REPO_PATH is not set).
BASE_REPOS_PATH = os.environ.get('BASE_REPOS_PATH', os.path.abspath('repos'))

# JSON file mapping commit hashes -> {author, repo} (e.g. a case's input_commits.json or a global map).
COMMITS_JSON_PATH = os.environ.get('COMMITS_JSON_PATH', os.path.abspath('commits.json'))
# Global cache for commit mappings (loaded once at startup)
COMMIT_TO_REPO_MAP = {}


def load_commit_mappings(json_path: str) -> Dict[str, Dict[str, str]]:
    """
    Load commit to repo mappings from JSON file
    
    Args:
        json_path: Path to JSON file with commit information
        
    Returns:
        Dictionary mapping commit hashes to {author, repo}
        
    Expected JSON format:
    [
      {
        "author": "Azure",
        "repo": "azure-uamqp-c",
        "base_commit": "12ddb3a31a5a97f55b06fa5d74c59a1d84ad78fe",
        "base_commit_parent": "e8884e55b54bd7af8fe29299e5899720870575c4",
        "later_commit": "399a2e49d99d66702ac1811f7a8cc6ba3ef65293",
        "later_commit_parent": "59d93221a174c39effcce42c131bd7bbf18c1b68"
      },
      ...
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
    """
    Find repository author and name from commit hash
    
    Args:
        commit_hash: Commit hash (can be 7-char or full)
        
    Returns:
        Dictionary with 'author' and 'repo', or None if not found
    """
    # Try full hash first
    if commit_hash in COMMIT_TO_REPO_MAP:
        return COMMIT_TO_REPO_MAP[commit_hash]
    
    # Try 7-char prefix
    prefix = commit_hash[:7]
    if prefix in COMMIT_TO_REPO_MAP:
        return COMMIT_TO_REPO_MAP[prefix]
    
    return None


def construct_repo_path(author: str, repo: str) -> str:
    """
    Construct full repository path from author and repo name
    
    Args:
        author: Repository author/organization
        repo: Repository name
        
    Returns:
        Full path to repository
    """
    # the REPO_PATH env var overrides the author/repo layout
    override = os.environ.get("REPO_PATH")
    if override:
        return override
    return os.path.join(BASE_REPOS_PATH, author, repo)


@dataclass
class VariableMatch:
    """A variable match with priority"""
    variable_name: str
    filepath: str
    line_number: int
    line_content: str
    context: str
    declaration_type: str  # 'local', 'parameter', 'field', 'global', 'macro', 'enum'
    function_name: Optional[str]  # None if global
    match_priority: int  # 1=best (file+function), 2=good (file only), 3=fallback (other)


def checkout_commit(repo_path: str, commit_hash: str) -> tuple[bool, str, Optional[str]]:
    """
    Checkout a specific commit in a git repository
    
    Args:
        repo_path: Path to the git repository
        commit_hash: Commit hash to checkout
        
    Returns:
        Tuple of (success, message, temp_path)
    """
    repo_path = os.path.abspath(repo_path)
    
    if not os.path.isdir(os.path.join(repo_path, '.git')):
        return False, f"Error: '{repo_path}' is not a git repository", None
    
    try:
        temp_dir = tempfile.mkdtemp(prefix=f"var_search_{commit_hash[:7]}_")
        
        # Clone with shared objects to save space
        result = subprocess.run(
            ['git', 'clone', '--shared', '--no-checkout', repo_path, temp_dir],
            capture_output=True,
            text=True,
            timeout=60
        )
        
        if result.returncode != 0:
            shutil.rmtree(temp_dir, ignore_errors=True)
            return False, f"Git clone failed: {result.stderr}", None
        
        # Checkout the specific commit
        result = subprocess.run(
            ['git', 'checkout', commit_hash],
            cwd=temp_dir,
            capture_output=True,
            text=True,
            timeout=30
        )
        
        if result.returncode != 0:
            shutil.rmtree(temp_dir, ignore_errors=True)
            return False, f"Git checkout failed: {result.stderr}", None
        
        return True, f"Successfully checked out commit {commit_hash[:7]}", temp_dir
    
    except subprocess.TimeoutExpired:
        return False, "Git operation timed out", None
    except Exception as e:
        return False, f"Error during checkout: {str(e)}", None


def search_variable_auto(
    variable_name: str,
    commit_hash: str,
    function_hint: Optional[str] = None,
    filepath_hint: Optional[str] = None,
    author_override: Optional[str] = None,
    repo_override: Optional[str] = None
) -> str:
    """
    Search for variable with automatic repository detection from commit hash
    
    Args:
        variable_name: Variable to search for (REQUIRED)
        commit_hash: Commit hash to search at (REQUIRED)
        function_hint: Optional function name hint
        filepath_hint: Optional filepath hint
        author_override: Optional author override (if not using auto-detection)
        repo_override: Optional repo override (if not using auto-detection)
        
    Returns:
        Formatted string with results
    """
    
    # Determine author and repo
    if author_override and repo_override:
        # Use provided override
        author = author_override
        repo = repo_override
        detection_method = "manual override"
    else:
        # Auto-detect from commit hash
        repo_info = find_repo_info(commit_hash)
        
        if repo_info is None:
            return (f"✗ Error: Commit '{commit_hash}' not found in mappings\n"
                    f"   JSON file: {COMMITS_JSON_PATH}\n"
                    f"   Loaded mappings: {len(COMMIT_TO_REPO_MAP)} commits\n"
                    f"   Hint: Check if the commit exists in your JSON file")
        
        author = repo_info['author']
        repo = repo_info['repo']
        detection_method = "auto-detected from commit"
    
    # Construct repository path
    repo_path = construct_repo_path(author, repo)
    
    # Verify repository exists
    if not os.path.exists(repo_path):
        return (f"✗ Error: Repository path does not exist\n"
                f"   Expected path: {repo_path}\n"
                f"   Author: {author}\n"
                f"   Repo: {repo}\n"
                f"   Base path: {BASE_REPOS_PATH}\n"
                f"   Hint: Check if the repository is cloned at the expected location")
    
    # Checkout the commit
    success, message, temp_path = checkout_commit(repo_path, commit_hash)
    
    if not success:
        return f"✗ {message}"
    
    try:
        # Search in the checked out code
        matches = find_variable_with_priority(variable_name, temp_path, filepath_hint, function_hint)
        
        # Prioritize matches
        priority_1_matches = [m for m in matches if m.match_priority == 1]
        priority_2_matches = [m for m in matches if m.match_priority == 2]
        priority_3_matches = [m for m in matches if m.match_priority == 3]
        
        search_strategy = ""
        results_to_show = []
        
        if priority_1_matches:
            search_strategy = f"✓ Found with FILE + FUNCTION hints"
            results_to_show = priority_1_matches
        elif priority_2_matches:
            search_strategy = f"⚠ Found in file only (function hint downgraded)"
            results_to_show = priority_2_matches
        elif priority_3_matches:
            if filepath_hint:
                search_strategy = f"⚠ Searching entire repository (file hint downgraded)"
            else:
                search_strategy = f"✓ Found in repository"
            results_to_show = priority_3_matches
        else:
            return f"✗ Variable '{variable_name}' not found in repository at commit {commit_hash[:7]}"
        
        # Format output
        output = []
        output.append("="*80)
        output.append(f"VARIABLE SEARCH: {variable_name}")
        output.append(f"Repository: {author}/{repo} ({detection_method})")
        output.append(f"Commit: {commit_hash[:7]}")
        output.append(f"Strategy: {search_strategy}")
        output.append(f"Results: {len(results_to_show)} match(es)")
        output.append("="*80)
        
        for i, match in enumerate(results_to_show, 1):
            relative_path = match.filepath.replace(temp_path, '').lstrip('/')
            
            output.append(f"\n[{i}] Type: {match.declaration_type.upper()}")
            output.append(f"    File: {relative_path}")
            output.append(f"    Line: {match.line_number}")
            if match.function_name:
                output.append(f"    Function: {match.function_name}")
            else:
                output.append(f"    Scope: Global")
            output.append(f"    Code: {match.line_content}")
            output.append(f"\n    Context:")
            output.append("    " + "\n    ".join(match.context.split('\n')))
            output.append("")
        
        return '\n'.join(output)
    
    finally:
        # Cleanup temporary directory
        if temp_path and os.path.exists(temp_path):
            shutil.rmtree(temp_path, ignore_errors=True)


def find_variable_with_priority(
    variable_name: str,
    repo_path: str,
    filepath_hint: Optional[str] = None,
    function_hint: Optional[str] = None
) -> List[VariableMatch]:
    """
    Find variable declarations with priority based on file and function context
    """
    all_matches = []
    supported_extensions = {'.c', '.h', '.cpp', '.hpp', '.cc', '.cxx', '.java', '.py'}
    
    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in {'.git', '.svn', 'node_modules', '__pycache__', 'build', 'dist', 'target'}]
        
        for file in files:
            ext = os.path.splitext(file)[1].lower()
            if ext not in supported_extensions:
                continue
            
            filepath = os.path.join(root, file)
            
            try:
                matches = _find_variable_in_file(filepath, variable_name, ext, function_hint)
                
                for match in matches:
                    priority = _calculate_priority(
                        match.filepath,
                        match.function_name,
                        filepath_hint,
                        function_hint
                    )
                    match.match_priority = priority
                
                all_matches.extend(matches)
            
            except Exception as e:
                pass
    
    all_matches.sort(key=lambda x: (x.match_priority, x.filepath, x.line_number))
    
    return all_matches


def _calculate_priority(
    found_filepath: str,
    found_function: Optional[str],
    filepath_hint: Optional[str],
    function_hint: Optional[str]
) -> int:
    """Calculate match priority"""
    file_matches = False
    function_matches = False
    
    if filepath_hint:
        normalized_found = found_filepath.replace('\\', '/').lower()
        normalized_hint = filepath_hint.replace('\\', '/').lower()
        
        if normalized_hint in normalized_found or normalized_found.endswith(normalized_hint):
            file_matches = True
    
    if function_hint and found_function:
        if function_hint == found_function:
            function_matches = True
    
    if file_matches and function_matches:
        return 1
    elif file_matches:
        return 2
    else:
        return 3


def _find_variable_in_file(
    filepath: str,
    var_name: str,
    ext: str,
    function_context: Optional[str]
) -> List[VariableMatch]:
    """Find variable in a single file"""
    
    with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
        content = f.read()
    
    if ext == '.py':
        return _find_python_variable_with_context(content, var_name, filepath)
    elif ext in {'.c', '.h', '.cpp', '.hpp', '.cc', '.cxx'}:
        return _find_c_cpp_variable_with_context(content, var_name, filepath)
    elif ext == '.java':
        return _find_java_variable_with_context(content, var_name, filepath)
    
    return []


def _find_python_variable_with_context(content: str, var_name: str, filepath: str) -> List[VariableMatch]:
    """Find Python variables with function context"""
    matches = []
    lines = content.split('\n')
    
    try:
        tree = ast.parse(content)
        
        class VariableFinder(ast.NodeVisitor):
            def __init__(self):
                self.current_func = None
            
            def visit_FunctionDef(self, node):
                old_func = self.current_func
                self.current_func = node.name
                
                for arg in node.args.args:
                    if arg.arg == var_name:
                        start = max(0, node.lineno - 2)
                        end = min(len(lines), node.lineno + 2)
                        context = '\n'.join(lines[start:end])
                        
                        matches.append(VariableMatch(
                            variable_name=var_name,
                            filepath=filepath,
                            line_number=node.lineno,
                            line_content=lines[node.lineno - 1].strip(),
                            context=context,
                            declaration_type='parameter',
                            function_name=self.current_func,
                            match_priority=3
                        ))
                
                self.generic_visit(node)
                self.current_func = old_func
            
            def visit_Assign(self, node):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id == var_name:
                        line_num = node.lineno
                        start = max(0, line_num - 2)
                        end = min(len(lines), line_num + 2)
                        context = '\n'.join(lines[start:end])
                        
                        decl_type = 'local' if self.current_func else 'global'
                        
                        matches.append(VariableMatch(
                            variable_name=var_name,
                            filepath=filepath,
                            line_number=line_num,
                            line_content=lines[line_num - 1].strip(),
                            context=context,
                            declaration_type=decl_type,
                            function_name=self.current_func,
                            match_priority=3
                        ))
                
                self.generic_visit(node)
        
        finder = VariableFinder()
        finder.visit(tree)
    
    except SyntaxError:
        pass
    
    return matches


def _find_c_cpp_variable_with_context(content: str, var_name: str, filepath: str) -> List[VariableMatch]:
    """Find C/C++ variables with function context"""
    matches = []
    lines = content.split('\n')
    
    function_ranges = _find_function_ranges_c_cpp(content)
    
    patterns = [
        (rf'^\s*#define\s+{re.escape(var_name)}\b', 'macro'),
        (rf'^\s*{re.escape(var_name)}\s*[=,]', 'enum_value'),
        (rf'^\s*(?:extern\s+|static\s+|const\s+|constexpr\s+)*\w+\s+{re.escape(var_name)}\s*[=;\[]', 'variable'),
        (rf'^\s*(?:extern\s+|static\s+|const\s+)*\w+\s*\*+\s*{re.escape(var_name)}\s*[=;]', 'pointer'),
        (rf'^\s*(?:extern\s+|static\s+|const\s+)*\w+\s+{re.escape(var_name)}\s*\[', 'array'),
        (rf'^\s*typedef\s+.*\s+{re.escape(var_name)}\s*;', 'typedef'),
    ]
    
    for i, line in enumerate(lines):
        for pattern, decl_type in patterns:
            if re.search(pattern, line):
                line_num = i + 1
                
                function_name = None
                for func_name, (start, end) in function_ranges.items():
                    if start <= line_num <= end:
                        function_name = func_name
                        break
                
                if function_name:
                    final_decl_type = 'local'
                else:
                    final_decl_type = decl_type if decl_type in ['macro', 'enum_value'] else 'global'
                
                start = max(0, i - 2)
                end = min(len(lines), i + 3)
                context = '\n'.join(lines[start:end])
                
                matches.append(VariableMatch(
                    variable_name=var_name,
                    filepath=filepath,
                    line_number=line_num,
                    line_content=line.strip(),
                    context=context,
                    declaration_type=final_decl_type,
                    function_name=function_name,
                    match_priority=3
                ))
                break
    
    return matches


def _find_function_ranges_c_cpp(content: str) -> Dict[str, tuple]:
    """Find all function definitions and their line ranges in C/C++"""
    function_ranges = {}
    
    pattern = r'''
        (?:template\s*<[^>]+>\s*)?
        (?:static\s+|inline\s+|virtual\s+|extern\s+|const\s+|constexpr\s+)*
        (?:\w+(?:\s*::\s*\w+)*
        (?:\s*[*&]+)?
        (?:\s*<[^>]+>)?
        \s+)
        (\w+)
        \s*\([^)]*\)
        (?:\s*const)?
        (?:\s*noexcept)?
        (?:\s*override)?
        \s*\{
    '''
    
    matches = re.finditer(pattern, content, re.VERBOSE | re.MULTILINE)
    
    for match in matches:
        func_name = match.group(1)
        start_pos = match.start()
        start_line = content[:start_pos].count('\n') + 1
        
        end_pos = _find_matching_brace(content, match.end() - 1)
        if end_pos:
            end_line = content[:end_pos].count('\n') + 1
            function_ranges[func_name] = (start_line, end_line)
    
    return function_ranges


def _find_matching_brace(content: str, start_pos: int) -> Optional[int]:
    """Find matching closing brace"""
    brace_count = 0
    in_string = False
    in_char = False
    escape_next = False
    
    i = start_pos
    while i < len(content):
        char = content[i]
        
        if escape_next:
            escape_next = False
            i += 1
            continue
        
        if char == '\\' and (in_string or in_char):
            escape_next = True
            i += 1
            continue
        
        if char == '"' and not in_char:
            in_string = not in_string
        
        if char == "'" and not in_string:
            in_char = not in_char
        
        if not in_string and not in_char:
            if char == '{':
                brace_count += 1
            elif char == '}':
                brace_count -= 1
                if brace_count == 0:
                    return i
        
        i += 1
    
    return None


def _find_java_variable_with_context(content: str, var_name: str, filepath: str) -> List[VariableMatch]:
    """Find Java variables with method context"""
    matches = []
    lines = content.split('\n')
    
    method_ranges = _find_method_ranges_java(content)
    
    patterns = [
        (rf'^\s*(?:public|private|protected)?\s*(?:static\s+)?(?:final\s+)?\w+\s+{re.escape(var_name)}\s*[=;]', 'field'),
        (rf'^\s*{re.escape(var_name)}\s*[,;(]', 'enum_constant'),
        (rf'^\s*\w+\s+{re.escape(var_name)}\s*[=;]', 'variable'),
    ]
    
    for i, line in enumerate(lines):
        for pattern, decl_type in patterns:
            if re.search(pattern, line):
                line_num = i + 1
                
                method_name = None
                for meth_name, (start, end) in method_ranges.items():
                    if start <= line_num <= end:
                        method_name = meth_name
                        break
                
                final_decl_type = 'local' if method_name else decl_type
                
                start = max(0, i - 2)
                end = min(len(lines), i + 3)
                context = '\n'.join(lines[start:end])
                
                matches.append(VariableMatch(
                    variable_name=var_name,
                    filepath=filepath,
                    line_number=line_num,
                    line_content=line.strip(),
                    context=context,
                    declaration_type=final_decl_type,
                    function_name=method_name,
                    match_priority=3
                ))
                break
    
    return matches


def _find_method_ranges_java(content: str) -> Dict[str, tuple]:
    """Find all method definitions and their line ranges in Java"""
    method_ranges = {}
    
    pattern = r'''
        (?:public|private|protected)?\s*
        (?:static\s+)?
        (?:final\s+)?
        (?:synchronized\s+)?
        (?:<[^>]+>\s+)?
        (?:\w+(?:\s*<[^>]+>)?
        (?:\s*\[\s*\])*
        \s+)
        (\w+)
        \s*\([^)]*\)
        (?:\s+throws\s+[\w\s,<>]+)?
        \s*\{
    '''
    
    matches = re.finditer(pattern, content, re.VERBOSE | re.MULTILINE)
    
    for match in matches:
        method_name = match.group(1)
        start_pos = match.start()
        start_line = content[:start_pos].count('\n') + 1
        
        end_pos = _find_matching_brace(content, match.end() - 1)
        if end_pos:
            end_line = content[:end_pos].count('\n') + 1
            method_ranges[method_name] = (start_line, end_line)
    
    return method_ranges


# ==================== MCP TOOLS ====================

@mcp.tool(description="Search for variable declaration - automatically detects repo from commit hash")
def search_variable(
    variable_name: str,
    commit_hash: str,
    function_name: Optional[str] = None,
    file_path: Optional[str] = None
) -> str:
    """
    Search for variable declaration with automatic repository detection
    
    The tool automatically finds which repository a commit belongs to by reading
    the commits JSON file. No need to specify author or repo name!
    
    Args:
        variable_name: Name of the variable to search for (REQUIRED)
                      Examples: "buffer_size", "AV_CODEC_ID_ARGO", "*ctx"
        commit_hash: Commit hash to search at (REQUIRED, 7+ characters)
                    Examples: "12ddb3a", "12ddb3a31a5a97f55b06fa5d74c59a1d84ad78fe"
        function_name: Optional function name hint for better matching
                      Example: "decode_frame"
        file_path: Optional filepath hint for better matching
                  Example: "libavcodec/argo.c"
        
    Returns:
        Variable declaration information with context
        
    Configuration:
        Set these environment variables before starting the MCP server:
        - BASE_REPOS_PATH: Base directory containing author/repo folders
          Default: /data1/ /2024_data/2024_repos
        - COMMITS_JSON_PATH: Path to JSON file with commit mappings
          Default: ./commits.json
        
    Example Usage:
        # Simple search - just variable and commit
        search_variable(
            variable_name="buffer_size",
            commit_hash="12ddb3a"
        )
        
        # With hints for better precision
        search_variable(
            variable_name="buffer_size",
            commit_hash="12ddb3a",
            function_name="decode_frame",
            file_path="src/decoder.c"
        )
    """
    result = search_variable_auto(
        variable_name=variable_name,
        commit_hash=commit_hash,
        function_hint=function_name,
        filepath_hint=file_path
    )
    
    return result


# ==================== INITIALIZATION ====================

def initialize_server():
    """Initialize server by loading commit mappings"""
    global COMMIT_TO_REPO_MAP
    
    print(f"Initializing Variable Search MCP Server...")
    print(f"Base repos path: {BASE_REPOS_PATH}")
    print(f"Commits JSON path: {COMMITS_JSON_PATH}")
    
    COMMIT_TO_REPO_MAP = load_commit_mappings(COMMITS_JSON_PATH)
    
    if not COMMIT_TO_REPO_MAP:
        print("WARNING: No commit mappings loaded. Search will not work without valid commits JSON.")
    
    print(f"Server ready! Loaded {len(COMMIT_TO_REPO_MAP)} commit mappings.")


if __name__ == "__main__":
    initialize_server()
    # MCP_TRANSPORT: stdio (default) or streamable-http / sse for a standalone server, e.g.
    #   MCP_TRANSPORT=streamable-http FASTMCP_PORT=8902 python extract_var_mcp.py
    transport = os.environ.get("MCP_TRANSPORT", "stdio")
    if transport in ("http", "streamable-http", "streamable_http"):
        transport = "streamable-http"
    if transport != "stdio":
        mcp.settings.host = os.environ.get("FASTMCP_HOST", "127.0.0.1")
        mcp.settings.port = int(os.environ.get("FASTMCP_PORT", "8902"))
        print(f"Starting Variable_Searcher over {transport} at {mcp.settings.host}:{mcp.settings.port} (endpoint /mcp)")
    mcp.run(transport=transport)