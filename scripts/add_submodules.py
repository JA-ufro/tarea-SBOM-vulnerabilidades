import json
import subprocess
import sys
from pathlib import Path

def _run_git_command(args, cwd, error_msg):
    """Helper to run git commands"""
    try:
        subprocess.run(args, check=True, cwd=cwd, capture_output=True)
        return True
    except subprocess.CalledProcessError as e:
        print(f"{error_msg}: {e}")
        return False
    except FileNotFoundError:
        print("Error: 'git' command not found. Is Git installed and in your PATH?")
        sys.exit(1)

def _get_submodules_from_gitmodules(gitmodules_path):
    """Parse .gitmodules and return list of submodule paths"""
    if not gitmodules_path.exists():
        return []
    
    paths = []
    with open(gitmodules_path, 'r') as f:
        for line in f:
            if line.startswith('\tpath = '):
                path = line.split(' = ', 1)[1].strip()
                paths.append(path)
    return paths

def _get_desired_repos(repos_file):
    """Load repos from repos.json"""
    if not repos_file.exists():
        print(f"Error: Repositories file not found at {repos_file}")
        sys.exit(1)
    
    with open(repos_file, 'r') as f:
        data = json.load(f)
    
    return [repo.get("path") for repo in data.get("repositories", [])]


def _is_submodule_registered(repo_root, submodule_path):
    """Return True when submodule path is registered in git index (mode 160000)."""
    try:
        result = subprocess.run(
            ["git", "ls-files", "--stage", "--", submodule_path],
            check=False,
            cwd=repo_root,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        print("Error: 'git' command not found. Is Git installed and in your PATH?")
        sys.exit(1)

    if result.returncode != 0:
        return False

    for line in result.stdout.splitlines():
        parts = line.split()
        if parts and parts[0] == "160000":
            return True
    return False


def _is_path_in_gitmodules(gitmodules_path, submodule_path):
    if not gitmodules_path.exists():
        return False
    with open(gitmodules_path, 'r') as gm_file:
        return submodule_path in gm_file.read()


def _remove_submodule_section_from_gitmodules(repo_root, submodule_path):
    """Remove submodule section from .gitmodules directly, tolerating missing sections."""
    try:
        result = subprocess.run(
            [
                "git",
                "config",
                "--file",
                ".gitmodules",
                "--remove-section",
                f"submodule.{submodule_path}",
            ],
            check=False,
            cwd=repo_root,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        print("Error: 'git' command not found. Is Git installed and in your PATH?")
        sys.exit(1)

    # exit code 5 means section/key not found; that's acceptable for cleanup.
    if result.returncode in {0, 5}:
        return True

    stderr = (result.stderr or "").strip() or "unknown error"
    print(f"Failed to remove section submodule.{submodule_path} from .gitmodules: {stderr}")
    return False

def remove_submodules(repo_root, paths_to_keep):
    """Remove submodules that are NOT in paths_to_keep"""
    gitmodules_path = repo_root / ".gitmodules"
    current_submodules = _get_submodules_from_gitmodules(gitmodules_path)
    
    for submodule_path in current_submodules:
        if submodule_path not in paths_to_keep:
            print(f"Removing submodule: {submodule_path}")
            cleanup_ok = True
            
            # Remove from .git/config
            if not _run_git_command(
                ["git", "config", "--file", ".git/config", "--remove-section", f"submodule.{submodule_path}"],
                repo_root,
                f"Failed to remove {submodule_path} from config"
            ):
                cleanup_ok = False
            
            # Deinit the submodule
            if not _run_git_command(
                ["git", "submodule", "deinit", "-f", submodule_path],
                repo_root,
                f"Failed to deinit {submodule_path}"
            ):
                cleanup_ok = False
            
            # Remove from .gitmodules
            if not _remove_submodule_section_from_gitmodules(repo_root, submodule_path):
                cleanup_ok = False

            # Remove from index (if present)
            if not _run_git_command(
                ["git", "rm", "--cached", submodule_path],
                repo_root,
                f"Failed to remove {submodule_path} from index"
            ):
                cleanup_ok = False
            
            # Remove the directory
            submodule_dir = repo_root / submodule_path
            if submodule_dir.exists():
                import shutil
                try:
                    shutil.rmtree(submodule_dir)
                except Exception as exc:
                    print(f"Failed to remove directory {submodule_dir}: {exc}")
                    cleanup_ok = False

            if cleanup_ok:
                print(f"Removed {submodule_path}")
            else:
                print(f"Cleanup incomplete for {submodule_path}; continuing sync.")

def add_submodules(repo_root, repos_data):
    """
    Add submodules from repos.json
    """
    gitmodules_path = repo_root / ".gitmodules"
    
    for repo in repos_data.get("repositories", []):
        url = repo.get("url")
        path = repo.get("path")
        ref = repo.get("ref")  # Optional: branch/tag to checkout

        if not url or not path:
            print(f"Skipping invalid repository entry: {repo}")
            continue

        # A path in .gitmodules is not enough; it must also exist in git index.
        in_gitmodules = _is_path_in_gitmodules(gitmodules_path, path)
        registered = _is_submodule_registered(repo_root, path)

        already_added = registered
        if already_added:
            print(f"Submodule '{path}' already registered. Skipping add.")
        elif in_gitmodules:
            print(
                f"Submodule '{path}' appears in .gitmodules but is not registered in index. "
                "Re-adding with --force."
            )

        if not already_added:
            print(f"Adding submodule: {url} to {path}")
            if not _run_git_command(
                ["git", "submodule", "add", "--force", url, path],
                repo_root,
                f"Failed to add submodule {url}"
            ):
                continue
        
        # Checkout specific ref (branch/tag) if provided
        if ref and (repo_root / path).exists():
            print(f"Checking out {ref} in {path}...")
            if _run_git_command(
                ["git", "checkout", ref],
                repo_root / path,
                f"Failed to checkout {ref} in {path}"
            ):
                print(f"✓ Checked out {ref}")

def sync_submodules():
    """
    Reads repos.json and syncs Git submodules to match.
    Adds new repos and removes repos not in repos.json.
    """
    repo_root = Path(__file__).resolve().parents[1]
    repos_file = repo_root / "data" / "repos.json"

    if not repos_file.exists():
        print(f"Error: Repositories file not found at {repos_file}")
        sys.exit(1)

    with open(repos_file, 'r') as f:
        repos_data = json.load(f)

    desired_paths = _get_desired_repos(repos_file)
    
    # First: remove submodules NOT in repos.json
    remove_submodules(repo_root, desired_paths)
    
    # Then: add submodules from repos.json
    add_submodules(repo_root, repos_data)

    # Keep local metadata aligned with current .gitmodules state
    _run_git_command(
        ["git", "add", ".gitmodules"],
        repo_root,
        "Failed to stage .gitmodules updates"
    )

    print("\nSyncing submodule metadata...")
    _run_git_command(
        ["git", "submodule", "sync", "--recursive"],
        repo_root,
        "Failed to sync submodules"
    )
    
    # Finally: initialize and update all submodules
    print("\nInitializing submodule directories...")
    _run_git_command(
        ["git", "submodule", "update", "--init", "--recursive"],
        repo_root,
        "Failed to update submodules"
    )
    
    print("\n✓ Submodule sync complete!")
    print("Note: Changes are NOT automatically committed. Use 'git status' to see dirty state.")

if __name__ == "__main__":
    sync_submodules()
