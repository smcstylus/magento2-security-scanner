# Icons

Source set: Remix Icon, `-line` variants only, 24x24 viewBox.
Every file is normalized for egui tinting: root `<svg>` carries `fill="#ffffff"`
(replaces the upstream `fill="currentColor"`), so the texture is white and the
app applies the colour at draw time.

| Canonical file   | Remix source (relative to the Remix set)  |
|------------------|-------------------------------------------|
| scans.svg        | System/search-line.svg                    |
| chat.svg         | Communication/chat-3-line.svg             |
| send.svg         | Business/send-plane-2-fill.svg            |
| stop.svg         | Media/stop-circle-line.svg                |
| robot.svg        | User & Faces/robot-2-line.svg             |
| database.svg     | Device/database-2-line.svg                |
| file-lock.svg    | Document/file-lock-line.svg               |
| code.svg         | Development/code-s-slash-line.svg         |
| plug.svg         | Others/plug-line.svg                      |
| timer.svg        | System/timer-line.svg                     |
| user-settings.svg | User & Faces/user-settings-line.svg       |
| shield-check.svg | System/shield-check-line.svg              |
| login.svg        | System/login-circle-line.svg              |
| journal.svg      | Document/file-list-3-line.svg             |
| settings.svg     | System/settings-4-line.svg                |
| help.svg         | System/question-line.svg                  |
| about.svg        | System/information-line.svg               |
| moon.svg         | Weather/moon-line.svg                     |
| sun.svg          | Weather/sun-line.svg                      |
| folder.svg       | Document/folder-3-line.svg                |
| folder-add.svg   | Document/folder-add-line.svg              |
| folder-open.svg  | Document/folder-open-line.svg             |
| edit.svg         | Design/edit-line.svg                      |
| delete.svg       | System/delete-bin-6-line.svg              |
| move.svg         | Arrows/arrow-left-right-line.svg          |
| copy.svg         | Document/file-copy-line.svg               |
| refresh.svg      | System/refresh-line.svg                   |
| terminal.svg     | Development/terminal-box-line.svg         |
| server.svg       | Device/server-line.svg                    |
| detect.svg       | Device/radar-line.svg                     |
| check.svg        | System/check-line.svg                     |
| close.svg        | System/close-line.svg                     |
| play.svg         | Media/play-line.svg                       |
| export.svg       | System/download-2-line.svg                |
| shield.svg       | System/shield-check-line.svg              |
| bug.svg          | Development/bug-line.svg                  |
| radar.svg        | Device/radar-line.svg                     |
| history.svg      | System/history-line.svg                   |
| key.svg          | Others/key-2-line.svg                     |
| sparkle.svg      | Weather/sparkling-line.svg                |
| star.svg         | System/star-line.svg                      |
| globe.svg        | Business/global-line.svg                  |
| upload.svg       | System/upload-2-line.svg                  |
| chat-new.svg     | Communication/chat-new-line.svg           |
| user.svg         | User & Faces/user-settings-line.svg       |

Note: `detect.svg` and `radar.svg` are the same glyph (radar-line). Swap
`detect.svg` for `System/search-eye-line.svg` if a distinct icon is wanted.

## Font

`assets/fonts/remixicon.ttf` (Remix Icon v4.9.1) e încorporat ca font de rezervă;
glifele folosite în texte sunt în `src/i18n.rs` → `mod ri` (coduri din remixicon.css).

## License

Remix Icon — https://remixicon.com — Apache License 2.0 — copyright Remix Design
