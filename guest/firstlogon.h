// firstlogon.h - winbox_guest --first-logon: run once by the image's unattend file, elevated, as
// the auto-logon account. Makes the guest look like a used office PC, keeps Defender running but out
// of the way, registers the agent for every logon, removes the setup's traces, then starts the agent.
//
// root / noSystem / seed are for the test suite: plant the profile into a folder, change nothing else.
#pragma once
#include <stdint.h>
#include <string>
#include <vector>

int RunFirstLogon(const std::wstring& root, bool noSystem, uint32_t seed);

// Real applications (winbox_image put the installers in C:\WinBoxGuest\setup\apps): what each one
// is run with, in order - runtimes, then Office, then the rest. Offline installers only (the guest
// has no network). `skipped` says why a file is not run.
//   .msi                         msiexec /i <file> /qn /norestart ALLUSERS=1
//   known .exe installers        their documented silent switches (Chrome, Firefox, 7-Zip, WinRAR,
//                                Acrobat Reader, Notepad++, VLC, Zoom, Visual C++, .NET, Java, Python ...)
//   office\setup.exe + *.xml     the Office Deployment Tool with an offline layout (/configure)
//   <installer>.args             its arguments, for any other installer
//   .msix / .appx (bundles)      provisioned by winbox_image before the first boot
struct AppInstall {
    std::wstring file, exe, args, skipped;
    int          order = 2;  // 0 runtimes, 1 Office, 2 the rest
};
std::vector<AppInstall> PlanAppInstalls(const std::wstring& dir);
