
import json
import os


def generate_planning_prompt(cve_id, c1_hash, c2_hash, cve_json_path, commits_jsonl_path, slicing_jsonl_path=None):
    """
    Generate a comprehensive planning prompt for CVE analysis.
    
    Args:
        cve_id: CVE ID string (e.g., "CVE-2024-11168")
        c1_hash: Commit hash for C1 (base commit)
        c2_hash: Commit hash for C2 (derived commit)
        cve_json_path: Path to CVE description JSON file
        commits_jsonl_path: Path to commits JSONL file
        slicing_jsonl_path: Optional path to interprocedural slicing JSONL file
    
    Returns:
        str: Formatted prompt string
    """
    
    # Load CVE data
    with open(cve_json_path, 'r', encoding='utf-8') as f:
        cve_data = json.load(f)
    
    # Find the specific CVE
    cve_json = None
    for cve in cve_data:
        if cve['cve_id'] == cve_id:
            cve_json = cve
            break
    
    if not cve_json:
        raise ValueError(f"CVE {cve_id} not found in {cve_json_path}")
    
    # Load commits and find C1 and C2
    commit_c1 = None
    commit_c2 = None
    
    with open(commits_jsonl_path, 'r', encoding='utf-8') as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line:  # Skip empty lines
                continue
            
            try:
                commit = json.loads(line)
                if commit['commit_hash'] == c1_hash:
                    commit_c1 = commit
                elif commit['commit_hash'] == c2_hash:
                    commit_c2 = commit
                
                if commit_c1 and commit_c2:
                    break
            except json.JSONDecodeError as e:
                print(f"⚠️  Skipping malformed JSON at line {line_num} in {commits_jsonl_path}")
                print(f"   Error: {e}")
                continue
    
    if not commit_c1:
        raise ValueError(f"Commit C1 with hash {c1_hash} not found in {commits_jsonl_path}")
    if not commit_c2:
        raise ValueError(f"Commit C2 with hash {c2_hash} not found in {commits_jsonl_path}")
    
    # Extract CVE information
    cve_id_str = cve_json['cve_id']
    description = cve_json['description']
    cwe_id = cve_json['cwe_id']
    
    # Get first non-GitHub URL
    related_url = next((url for url in cve_json['all_urls'] 
                       if 'github.com' not in url.lower()), None)
    
    # Build CVE section
    cve_section = f"""**CVE Information:**
- CVE ID: {cve_id_str}
- Vulnerability Description: {description}
- CWE ID: {cwe_id}"""
    
    if related_url:
        cve_section += f"\n- Related url: {related_url}"
    
    # Helper function to build commit section
    def build_commit_section(commit, label):
        # Extract message
        if isinstance(commit.get('message'), str):
            message = commit['message']
            # Extract subject (first line of commit message)
            subject = message.split('\n')[0]
            # Remove "commit <hash>" prefix if present
            if subject.startswith('commit '):
                lines = message.split('\n')
                if len(lines) > 1:
                    subject = lines[1] if lines[1].strip() else lines[0]
                else:
                    subject = lines[0]
        else:
            message = str(commit.get('message', ''))
            subject = message.split('\n')[0]
        
        commit_hash = commit['commit_hash']
        author = commit['author']
        repo = commit['repo']
        diff = commit.get('diff', '')
        
        section = f"""
**Commit {label}:**
- Hash: {commit_hash}
- Subject: {subject}
- Message: {message}
- Repository: {author}/{repo}"""
        
        # Add issues if they exist
        if commit.get('issues') and len(commit['issues']) > 0:
            for issue in commit['issues']:
                section += f"\n- Issue: {issue['number']}"
        
        # Add pulls if they exist (with title and URL)
        if commit.get('pulls') and len(commit['pulls']) > 0:
            for pull in commit['pulls']:
                section += f"\n- Pull: {pull['number']} - {pull['title']} ({pull['url']})"
        
        section += f"\n\n{label} Changes:\n```diff\n{diff}\n```"
        
        return section
    
    # Build C1 and C2 sections
    c1_section = build_commit_section(commit_c1, "C1 (Base CVE Patch)")
    c2_section = build_commit_section(commit_c2, "C2 (Later Commit)")
    
    # Load slicing data if provided
    slicing_section = ""
    if slicing_jsonl_path and os.path.exists(slicing_jsonl_path):
        slicing_section = load_slicing_context(c1_hash, c2_hash, slicing_jsonl_path)
    
    # Build complete prompt
    prompt = f"""You are an autonomous security analysis agent. Your task is to create a comprehensive execution plan to analyze {cve_id_str}.

You are an autonomous code analysis agent tasked with generating an information retrieval plan to analyze the relationship between two commits (C1 and C2) related to a CVE security patch. 

{cve_section}

{c1_section}

{c2_section}

{slicing_section}

Your Task:
Generate a comprehensive information retrieval plan as a JSON array. Each step should retrieve specific information about functions and variables from both commits.

Output Format:
[
{{
"step_number": 1,
"action": "get_issue",
"parameters": {{"owner": "author", "repo": "repo", "issue_number": 1234567}},
"reasoning": "Retrieve C1's GitHub issue to understand the original vulnerability context",
"expected_output": "Full issue description about issue 1234567"
}},
{{
"step_number": 2,
"action": "extract_function_with_info",
"parameters": {{"function_name": "main", "commit_hash":"abc1234", "filepath": "base/main.py"}},
"reasoning": "C1 ADDED this validation function - need complete implementation",
"expected_output": "Full source code of main"
}},
{{
"step_number": 3,
"action": "search_variable",
"parameters": {{"variable_name": "variable_1", "commit_hash":"abc1234", "function_hint": "main", "filepath_hint": "base/main.py"}},
"reasoning": "to check the variable_name is appear at where and the data type",
"expected_output": "initialization of variable"
}},
{{
"step_number": 4,
"action": "firecrawl_scrape",
"parameters": {{"url": "https://example.com", "formats": ["markdown"]}},
"reasoning": "Scrape url and get information",
"expected_output": "Markdown content of the page"
}},]
For example, if C1 and C2 has issue number, so that it is better to get the twp issue information through get_issue
Generate the complete plan now as valid JSON.
"""
    
    return prompt


def load_slicing_context(base_hash, later_hash, slicing_jsonl_path):
    """Load interprocedural slicing from JSONL and format it"""
    try:
        with open(slicing_jsonl_path, 'r', encoding='utf-8') as f:
            for line_num, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                
                try:
                    data = json.loads(line)
                    # Match by commit hashes
                    if (data.get('base_commit') == base_hash and 
                        data.get('later_commit') == later_hash):
                        
                        snippets = data.get('intersection_snippets', '')
                        
                        return f"""
**Interprocedural Code Slicing:**
This shows the intersecting code sections between C1 and C2:

{snippets}
"""
                except json.JSONDecodeError as e:
                    print(f"⚠️  Skipping malformed JSON at line {line_num} in {slicing_jsonl_path}")
                    print(f"   Error: {e}")
                    continue
    except Exception as e:
        print(f"⚠️  Warning: Could not load slicing data: {e}")
    
    return ""  # No slicing found or error occurred


def generate_information_prompt(cve_id, c1_hash, c2_hash, cve_json_path, commits_jsonl_path, slicing_jsonl_path=None):
    """
    Generate a comprehensive information prompt for CVE analysis.
    
    Args:
        cve_id: CVE ID string (e.g., "CVE-2024-11168")
        c1_hash: Commit hash for C1 (base commit)
        c2_hash: Commit hash for C2 (derived commit)
        cve_json_path: Path to CVE description JSON file
        commits_jsonl_path: Path to commits JSONL file
        slicing_jsonl_path: Optional path to interprocedural slicing JSONL file
    
    Returns:
        str: Formatted prompt string
    """
    
    # Load CVE data
    with open(cve_json_path, 'r', encoding='utf-8') as f:
        cve_data = json.load(f)
    
    # Find the specific CVE
    cve_json = None
    for cve in cve_data:
        if cve['cve_id'] == cve_id:
            cve_json = cve
            break
    
    if not cve_json:
        raise ValueError(f"CVE {cve_id} not found in {cve_json_path}")
    
    # Load commits and find C1 and C2
    commit_c1 = None
    commit_c2 = None
    
    with open(commits_jsonl_path, 'r', encoding='utf-8') as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if not line:  # Skip empty lines
                continue
            
            try:
                commit = json.loads(line)
                if commit['commit_hash'] == c1_hash:
                    commit_c1 = commit
                elif commit['commit_hash'] == c2_hash:
                    commit_c2 = commit
                
                if commit_c1 and commit_c2:
                    break
            except json.JSONDecodeError as e:
                print(f"⚠️  Skipping malformed JSON at line {line_num} in {commits_jsonl_path}")
                print(f"   Error: {e}")
                continue
    
    if not commit_c1:
        raise ValueError(f"Commit C1 with hash {c1_hash} not found in {commits_jsonl_path}")
    if not commit_c2:
        raise ValueError(f"Commit C2 with hash {c2_hash} not found in {commits_jsonl_path}")
    
    # Extract CVE information
    cve_id_str = cve_json['cve_id']
    description = cve_json['description']
    cwe_id = cve_json['cwe_id']
    
    # Get first non-GitHub URL
    related_url = next((url for url in cve_json['all_urls'] 
                       if 'github.com' not in url.lower()), None)
    
    # Build CVE section
    cve_section = f"""**CVE Information:**
- CVE ID: {cve_id_str}
- Vulnerability Description: {description}
- CWE ID: {cwe_id}"""
    
    if related_url:
        cve_section += f"\n- Related url: {related_url}"
    
    # Helper function to build commit section
    def build_commit_section(commit, label):
        # Extract message
        if isinstance(commit.get('message'), str):
            message = commit['message']
            # Extract subject (first line of commit message)
            subject = message.split('\n')[0]
            # Remove "commit <hash>" prefix if present
            if subject.startswith('commit '):
                lines = message.split('\n')
                if len(lines) > 1:
                    subject = lines[1] if lines[1].strip() else lines[0]
                else:
                    subject = lines[0]
        else:
            message = str(commit.get('message', ''))
            subject = message.split('\n')[0]
        
        commit_hash = commit['commit_hash']
        author = commit['author']
        repo = commit['repo']
        diff = commit.get('diff', '')
        
        section = f"""
**Commit {label}:**
- Hash: {commit_hash}
- Subject: {subject}
- Message: {message}
- Repository: {author}/{repo}"""
        
        # Add issues if they exist
        if commit.get('issues') and len(commit['issues']) > 0:
            for issue in commit['issues']:
                section += f"\n- Issue: {issue['number']}"
        
        # Add pulls if they exist (with title and URL)
        if commit.get('pulls') and len(commit['pulls']) > 0:
            for pull in commit['pulls']:
                section += f"\n- Pull: {pull['number']} - {pull['title']} ({pull['url']})"
        
        section += f"\n\n{label} Changes:\n```diff\n{diff}\n```"
        
        return section
    
    # Build C1 and C2 sections
    c1_section = build_commit_section(commit_c1, "C1 (Base CVE Patch)")
    c2_section = build_commit_section(commit_c2, "C2 (Later Commit)")
    
    # Load slicing data if provided
    slicing_section = ""
    if slicing_jsonl_path and os.path.exists(slicing_jsonl_path):
        slicing_section = load_slicing_context(c1_hash, c2_hash, slicing_jsonl_path)
    
    # Build complete prompt
    prompt = f"""Here are the description for {cve_id_str}.

{cve_section}

{c1_section}

{c2_section}

{slicing_section}
"""
    

    return prompt


# Example usage:
if __name__ == "__main__":
    prompt = generate_planning_prompt(
        cve_id="CVE-2024-21646",
        c1_hash="12ddb3a31a5a97f55b06fa5d74c59a1d84ad78fe",
        c2_hash="399a2e49d99d66702ac1811f7a8cc6ba3ef65293",
        cve_json_path="cve_description.json",
        commits_jsonl_path="2024_commits.jsonl",
    )
    
    print(prompt)