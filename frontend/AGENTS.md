# Frontend and Tauri

Own React, TypeScript, accessibility, visible state and the thin Tauri adapter.
The service decides policy and timers. Validate IPC data and test errors, offline
states, waiting and confirmation. Coordinate service contracts with the backend.

- Keep the UI primarily black and white, with readable type, strong contrast and
  keyboard access. Reuse the existing logo and distinguish states with words as
  well as color.
- Use accessible hour and minute controls with a 24-hour maximum. Explain what
  requesting, waiting and confirming do. Background reads must preserve editing
  and user actions.
- Show actual web filtering and SafeSearch status. Explain optional delayed
  removal and its recovery path without implying universal enforcement.
- Send Password Handler operations over the authenticated session socket. Keep
  secrets out of ordinary snapshots and clear displayed secrets on focus loss.
