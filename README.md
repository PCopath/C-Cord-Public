# C-Cord

C-Cord is a simplified Discord-style chat system written in C for the Applied Cryptography course in the Master's in Cybersecurity program at IPG (2025/26).

This public portfolio mirror preserves the team project history and includes the source code, phase reports, diagrams, mockups, protocol documentation, and test material. The original team repository is credited in the repository homepage.

## Current scope

The `phase3-latest` branch contains the most complete version currently available in this mirror:

- TCP client/server communication
- File-based user authentication
- Line-oriented command protocol
- Concurrent client handling with `fork()`
- Symmetric encryption and message authentication
- RSA demonstration and configurable cryptographic settings
- User listing, timestamps, colour output, diagnostics, and protocol tests

Earlier deliverables remain available in the `main` and `final-f9-f15` branches.

## Repository layout

- `ccord_phase1/` - Phase 1 implementation, documentation, mockups, and report
- `ccord_phase2/` - Phase 2 implementation and supporting material
- `F2_Report_CCord_Phase1.docx` - Phase 1 report
- `CA_IPG_Proj_2025-2026.pdf` - Course project specification

## Build

The project targets Linux or another POSIX-compatible environment with GCC:

```bash
gcc -Wall -o server server.c
gcc -Wall -o client client.c
```

Refer to the phase-specific documentation for the exact commands and protocol behaviour of each version.

## Attribution

This was a collaborative academic project. The public mirror is provided for portfolio and educational purposes and does not remove the contribution history or ownership of the original team members.
