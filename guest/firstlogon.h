// firstlogon.h - winbox_guest --first-logon: run once by the image's unattend file, elevated, as
// the auto-logon account. Makes the guest look like a used office PC, keeps Defender running but out
// of the way, registers the agent for every logon, removes the setup's traces, then starts the agent.
//
// root / noSystem / seed are for the test suite: plant the profile into a folder, change nothing else.
#pragma once
#include <stdint.h>
#include <string>

int RunFirstLogon(const std::wstring& root, bool noSystem, uint32_t seed);
