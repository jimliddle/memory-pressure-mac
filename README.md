# Memory Pressure

A small menu bar app for Apple Silicon Macs that shows how hard your Mac is working to find memory, and which programs are using it.

I wrote it because I run large local models alongside a browser and a few audio servers, and I kept opening Activity Monitor to check whether the machine was about to start swapping.

<img width="160" height="338" alt="image" src="https://github.com/user-attachments/assets/bc9d915d-d3a0-42f4-be6b-b43eb774b58c" />


## What it shows

In the menu bar there is a small gauge and a percentage. The gauge fills up as pressure rises and changes colour the same way Activity Monitor does:

- **Green:** fine. macOS has room to spare.
- **Yellow:** macOS is compressing memory and may start using swap. Things can slow down.
- **Red:** the Mac is short of memory. Quit something.

Click the gauge and a panel opens with:

- The current pressure level and a short note on what it means
- A graph of the last 10 minutes
- How your memory is split between app memory, wired, compressed, cached files and free, plus how much swap is in use
- The six processes using the most memory

Click any process in that list to see where it came from:

- **Started by:** the app macOS holds responsible for it. A server you started from a terminal shows the terminal; one started by an app shows that app; a background service shows launchd.
- **Launch chain:** the process, its parent, and so on back to launchd
- **Program file:** the full path to the program, with a button to show it in Finder
- **Working folder:** the folder it was started in
- **Command:** the full command line it was run with, which usually includes the model file and port for things like `llama-server`
- **User** and how long it has been running
- A **Quit** button, which asks you to confirm before it stops the process

There are also three options at the bottom of the panel: hide the percentage in the menu bar, get a notification when pressure turns yellow or red, and open the app when you log in.

## Requirements

- A Mac with Apple Silicon (M1 or later)
- macOS 13 Ventura or later
- Apple's Command Line Tools, which provide the Swift compiler. If you don't have them, the build script will open the installer for you.

## Install

1. Download this repository, either with **Code → Download ZIP** on GitHub or with:

   ```
   git clone https://github.com/jimliddle/memory-pressure-mac.git
   ```

2. Open the folder in Finder and double-click **Build and Install.command**.

The script compiles the app, copies it to the Applications folder in your home folder (`~/Applications/Memory Pressure.app`), and starts it. Look for the gauge in the menu bar.

If macOS refuses to open the script because it came from the internet, right-click it and choose **Open**, then confirm. This usually only happens with the ZIP download.

To update later, pull or download the latest version and run the script again. It quits the running copy before installing the new one.

If something goes wrong, the script writes everything it did to `build.log` in the same folder.

### Building from Terminal

If you prefer:

```
cd memory-pressure-mac
./"Build and Install.command"
```

## How the numbers are worked out

Everything comes straight from the macOS kernel. The app doesn't need any special permissions and doesn't send anything anywhere.

- **Colour:** `kern.memorystatus_vm_pressure_level`, the same signal Activity Monitor uses for its green, yellow and red graph.
- **Percentage:** 100 minus `kern.memorystatus_level`, the kernel's estimate of how much memory is still available. This is the figure the `memory_pressure` command prints. It tracks Activity Monitor's pressure graph closely but isn't guaranteed to match it exactly, because Apple doesn't publish how that graph is calculated.
- **Memory breakdown:** page counts from `host_statistics64`, grouped the same way Activity Monitor groups them. App memory is anonymous memory minus purgeable memory, and cached files are file-backed plus purgeable memory.
- **Per-process memory:** each process's physical footprint, which is the number Activity Monitor shows in its Memory column.

The app samples every two seconds and also refreshes immediately when the kernel announces a change in pressure.

## Limits

macOS only lets a normal app look closely at processes that belong to you. System processes such as `WindowServer` or `kernel_task` either won't appear in the top list or will show limited details, and the Quit button can't stop them.

## Uninstall

1. If you turned on **Open at login**, turn it off first.
2. Click the gauge and choose **Quit**.
3. Delete `~/Applications/Memory Pressure.app`.

## Files

- `Sources/main.swift` is the whole app.
- `Info.plist` describes the app bundle and keeps it out of the Dock.
- `Build and Install.command` builds, signs and installs it.

## Licence

MIT. See [LICENSE](LICENSE).
