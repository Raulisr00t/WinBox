// imagebuild.h - the parts of winbox_image.exe that decide rather than do (tested on any machine):
// which edition to install, who the PC belongs to, the unattend file, the manifest.
#pragma once
#include <stdint.h>
#include <string>
#include <vector>

struct WimEdition {
    unsigned     index = 0;
    std::wstring name;        // <NAME>, e.g. "Windows 11 Enterprise LTSC Evaluation"
    std::wstring editionId;   // <EDITIONID>, e.g. "EnterpriseSEval"
    std::wstring version;     // MAJOR.MINOR.BUILD.SPBUILD
    bool Evaluation() const;
};

// Every edition in a WIM / ESD's XML description (WIMGetImageInformation).
std::vector<WimEdition> ParseWimEditions(const std::wstring& xml);
// The best one for an analysis VM: Enterprise LTSC > IoT Enterprise LTSC > Enterprise > Pro (no
// "N" editions), else the first. nullptr if there are none.
const WimEdition* PickEdition(const std::vector<WimEdition>& editions);

// Who the PC belongs to: random, ordinary (seed 0 = random).
struct GuestIdentity {
    std::wstring user, fullName, password, computer, serial;  // serial: a Dell service tag
};
GuestIdentity RandomIdentity(uint32_t seed = 0);

// The unattend file: computer name, local administrator with auto-logon, the agent's first logon.
std::string UnattendXml(const GuestIdentity& id, const std::wstring& firstLogonCommand);

// base.json (read back by ReadImageManifest, controller/microvm.h). image / state: sizes and
// FILETIMEs of the finished files (0 = not yet: the manifest written before the first boot).
struct ImageManifest {
    WimEdition    edition;
    GuestIdentity identity;
    uint64_t      createdUtc = 0;  // FILETIME
    uint64_t      imageSize = 0, imageModified = 0;
    std::wstring  imageSha256;
    uint64_t      stateSize = 0, stateModified = 0;
    std::string   appsJson;  // the guest's apps.json: what ran, what got installed
};
std::string ManifestJson(const ImageManifest& m);
std::wstring Iso8601(uint64_t fileTimeUtc);
