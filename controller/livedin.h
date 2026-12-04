// livedin.h - a used-looking user profile with honeytokens, planted before the program starts.
//
// An empty profile is a classic sandbox tell ("no recent documents, no browser, fresh user").
// Before launch the controller plants, into the session's copy-on-write layer (so the user's
// real files are never touched and the program sees them as ordinary files of the machine):
//   decoys      documents, pictures, downloads, Recent shortcuts, browser history - backdated
//               by weeks. Any change to them (encrypt, rename, delete) is reported: ransomware.
//   honeytokens fake but realistic secrets: browser password / cookie stores (Chrome, Edge,
//               Firefox), crypto wallets (Electrum, Exodus, Ethereum keystore, MetaMask), SSH
//               and AWS keys, git and FileZilla credentials, Telegram / Discord sessions, a
//               KeePass database and a passwords.txt. Opening one is credential theft; any
//               of their random secrets showing up in network traffic is exfiltration.
#pragma once
#include <string>
#include <vector>
#include <map>

struct PlantedFile {
    std::wstring path;       // as the program sees it, lower case ("c:\users\x\desktop\passwords.txt")
    std::wstring what;       // "Chrome saved passwords", "document", ...
    std::wstring attack;     // technique when it is read (honeytokens)
    bool         honey = false;
    bool         decoy = false;  // ransomware canary (documents, pictures)
};

class LivedIn {
public:
    // fsRoot: <session>\fs; profile: the user's profile path; acFolder: the AppContainer's folder
    // (where the shell points LocalAppData inside the container). Returns the number of files.
    size_t Plant(const std::wstring& fsRoot, const std::wstring& profile, const std::wstring& acFolder);

    const PlantedFile* Match(const std::wstring& text) const;  // a planted file named in an event detail
    const std::string* Secret(const std::string& data) const;   // a honeytoken secret inside data
    // fs-layer file -> its content hash, for leaving unchanged plants out of the dropped files
    const std::map<std::wstring, std::wstring>& Hashes() const { return hashes_; }

private:
    void Put(const std::wstring& fsRoot, const std::wstring& virt, const std::string& data, const PlantedFile& meta,
             int daysAgo);
    std::vector<PlantedFile>            files_;
    std::vector<std::string>            secrets_;
    std::map<std::wstring, std::wstring> hashes_;  // lower-case fs path -> sha256
};
