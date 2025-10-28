"""
Encrypted Voting Tally Demo

This script demonstrates the workflow of a privacy-preserving vote tally using
a Fully Homomorphic Encryption (FHE) *style* workflow:

  1. Encrypt each vote (0 = No, 1 = Yes)
  2. Submit encrypted votes (simulated transport)
  3. Aggregate (add) ciphertexts under encryption
  4. Decrypt the total tally

The script runs in two modes:
  - sim (default) : uses a deterministic, local simulation of ciphertexts so the
                     demo is runnable anywhere (educational & safe)
  - fhe            : attempts to import `concrete` / `concrete-numpy`. If the
                     import succeeds you can wire real calls in place of the
                     DemoFHE methods (see README). If import fails it falls back
                     to simulation mode.

Run:
    python main.py
    python main.py --votes 1 0 1  # supply votes on the command line
    python main.py --mode fhe     # attempt to use concrete (requires installation)
"""
from __future__ import annotations
import argparse
import random
from typing import List

# Default mode — simulation. Change to "fhe" after wiring the real library.
DEFAULT_MODE = "sim"

# -----------------------------
# Simulation ciphertext object
# -----------------------------
class SimEncryptedInt:
    """
    A simple simulation of an encrypted integer.

    This is NOT real encryption. It wraps a plaintext masked by a random integer.
    The demo stores the masks in the secret state so the decryptor can remove
    their sum. The object supports addition so aggregation looks like real FHE.
    """
    def __init__(self, masked: int, mask: int):
        self.masked = masked  # plaintext + mask
        self.mask = mask      # the mask value

    def __add__(self, other: "SimEncryptedInt") -> "SimEncryptedInt":
        if not isinstance(other, SimEncryptedInt):
            raise TypeError("Can only add SimEncryptedInt to SimEncryptedInt")
        # Add masked values and masks (homomorphic-like)
        return SimEncryptedInt(self.masked + other.masked, self.mask + other.mask)

    def __repr__(self) -> str:
        return f"SimEncryptedInt(masked={self.masked}, mask={self.mask})"

# -----------------------------
# FHE-style interface (simulation backend)
# -----------------------------
class DemoFHE:
    """
    Tiny interface exposing keygen/encrypt/aggregate/decrypt to match FHE flow.

    Replace this class with a real implementation that uses Zama's concrete APIs
    to get actual FHE behavior.
    """
    def __init__(self, seed: int | None = None):
        # deterministic randomness to make demo reproducible
        self.rand = random.Random(seed)
        # store masks (secret state) so decrypt can remove them
        self._secret_masks: List[int] = []

    def keygen(self):
        """Generate secret state (simulation: clear stored masks)."""
        self._secret_masks = []
        print("[keygen] Generated demo secret state (simulation)")

    def encrypt(self, plaintext: int) -> SimEncryptedInt:
        """
        'Encrypt' a small integer (0 or 1). Creates a random mask and stores it
        in secret state. Returns a SimEncryptedInt as a ciphertext placeholder.
        """
        if plaintext not in (0, 1):
            raise ValueError("This demo only supports binary votes 0 or 1")
        mask = self.rand.randint(1_000_000, 9_999_999)
        masked = plaintext + mask
        self._secret_masks.append(mask)
        return SimEncryptedInt(masked=masked, mask=mask)

    def aggregate(self, ciphertexts: List[SimEncryptedInt]) -> SimEncryptedInt:
        """Homomorphically add ciphertexts (simulation: use object addition)."""
        if not ciphertexts:
            raise ValueError("No ciphertexts provided for aggregation")
        agg = ciphertexts[0]
        for c in ciphertexts[1:]:
            agg = agg + c
        return agg

    def decrypt(self, aggregated: SimEncryptedInt) -> int:
        """Remove masks and return the plaintext sum."""
        total_masks = sum(self._secret_masks)
        plaintext_sum = aggregated.masked - total_masks
        return plaintext_sum

# -----------------------------
# Demo runner
# -----------------------------
VOTES_EXAMPLE = [1, 0, 1, 1, 0]

def run_demo(votes: List[int], mode: str = "sim") -> None:
    # Validate votes
    if any(v not in (0, 1) for v in votes):
        raise ValueError("Votes must be 0 or 1")

    print("\n=== Encrypted Voting Tally Demo ===")
    print(f"Mode: {mode}")

    # If user requested 'fhe' try to import the concrete library (informative only)
    if mode == "fhe":
        try:
            import concrete  # noqa: F401
            print("[info] 'concrete' package imported. Edit this script to wire real FHE calls.")
            print("[warning] This script still uses the local simulation by default.")
        except Exception as e:
            print("[error] Could not import 'concrete' library:", e)
            print("Falling back to simulation mode.")
            mode = "sim"

    # Use the simulation backend by default (always runnable)
    backend = DemoFHE(seed=42)
    backend.keygen()

    # Encrypt votes (each returned object is a simulated ciphertext)
    encrypted_votes = [backend.encrypt(v) for v in votes]

    # For demo readability we print a human-friendly view of submitted votes.
    # In a real FHE system you would NOT be able to see plaintexts here.
    display_votes = [ct.masked - ct.mask for ct in encrypted_votes]  # recover saved plaintext for display
    print("Encrypted votes submitted:", display_votes)

    # Aggregate encrypted votes (homomorphic addition)
    aggregated = backend.aggregate(encrypted_votes)

    # Decrypt aggregated tally (only the secret-key holder can do this)
    decrypted_total = backend.decrypt(aggregated)

    print(f"Decrypted total = {decrypted_total} Yes votes")
    print("=================================\n")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="FHE Encrypted Voting Tally Demo")
    parser.add_argument("--mode", choices=("sim", "fhe"), default=DEFAULT_MODE,
                        help="Run mode: 'sim' (default) or 'fhe' (attempt to use concrete if installed)")
    parser.add_argument("--votes", nargs="*", type=int,
                        help="Space separated votes (0 or 1). If omitted a default example is used.")
    args = parser.parse_args()
    votes = args.votes if args.votes is not None and len(args.votes) > 0 else VOTES_EXAMPLE
    run_demo(votes=votes, mode=args.mode)
