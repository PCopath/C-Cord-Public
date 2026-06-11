# ROLES.md — Phase 1 Work Distribution

This file describes who owns what for the C-Cord Phase 1 defense on
**16/05/2026**. The group is using three of the roles defined on
page 4 of the project specification. Each role produces its own
section of the report, and the Team Manager compiles them into the
final document.

---

## Role assignments

| Member               | Role                                    |
|----------------------|-----------------------------------------|
| **Faustino Cunha**       | Team Manager                            |
| **Mehmet Yasir Balcı**   | Account Manager                         |
| **Ali Anıl Hazar**       | Development team                        |
| **Edson Muandula**       | Development team                        |

---

## Faustino — Team Manager

### Per the project document

Coordinate the group and the tasks of its members. Prepare general
and individual planning for the 3 stages of the project. Create the
Gantt map. Make the presentation of the work in the evaluation
class.

### Owns

- **§1** Introduction.
- **§6** Tools & Methodology.
- **§7** Project Planning + Gantt.
- **§9** Conclusions.
- **Figures 4, 6** — phases roadmap, Gantt chart.
- Compiling the report from the three role-specific sections.
- The slide deck (the `.pptx` file itself).
- Opening greeting and closing of the presentation.

### Prep checklist

- [ ] Compile the three role sections into the final report.
- [ ] Build the slide deck.
- [ ] Rehearse the opening and closing lines out loud.

---

## Yasir — Account Manager

### Per the project document

Propose and justify functional and non-functional requirements,
operating diagrams, and application mockups.

### Owns

- **§2** Functional Requirements (FR-01 to FR-10).
- **§3** Non-Functional Requirements (NFR-01 to NFR-08).
- **§5** Mockups overview.
- **Figure 5** — Client UI mockup.

### Prep checklist

- [ ] Read §2, §3 and §5 of the report cover to cover.
- [ ] Be able to explain each numbered requirement in your own
      words.
- [ ] Be ready to justify why each requirement was chosen for
      Phase 1.

---

## Anıl + Edson — Development team

### Per the project document

Develop the necessary software for each step.

### Own (together)

- **§4** Architecture & Protocol.
- **§7.1** Risk Register.
- **§7.2** Test Plan.
- **§8** Implementation Walkthrough.
- **Figures 1, 2, 3** — system architecture, login sequence,
  command flow.
- `server.c`, `client.c`, `users.txt`.
- `CODE_WALKTHROUGH.md` (the code reference for the defense).
- Running the live demo and capturing test transcripts.

### Prep checklist

- [ ] Read `CODE_WALKTHROUGH.md` cover to cover.
- [ ] Compile both files clean: `gcc -Wall -o server server.c &&
      gcc -Wall -o client client.c`.
- [ ] Be ready for the eight "what if we remove this line?"
      experiments in §5 of the walkthrough.
- [ ] Run all six tests on the laptop the night before and save
      the transcripts.
- [ ] Decide between the two of you who walks through which
      function during the defense.

---

## Slide deck overview

The deck has roughly ten slides, planned for about ten minutes.
Each member presents the slides that correspond to the sections
they own, so the presentation flows naturally from one owner to
the next.

The shape is:

- **Faustino** opens the deck (team intro, project overview,
  roadmap, planning) and closes it (conclusions, Q&A).
- **Yasir** presents the requirements and the UI mockup.
- **Anıl and Edson** present the architecture, the login and
  command-flow diagrams, the risks and tests, and run the live
  demo together.

End of file.
