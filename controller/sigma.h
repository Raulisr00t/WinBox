// sigma.h - Sigma rules (https://sigmahq.io) on WinBox's events.
//
// Analysts already write detections in Sigma; WinBox maps what it saw onto Sigma's Windows log
// sources, so their rules - and the community's - run on every analysis:
//   process_creation    Image, CommandLine, ParentImage, ParentCommandLine, ProcessId, ParentProcessId
//   registry_set        TargetObject (HKLM\..., HKU\...\value), Details, EventType SetValue, Image
//   registry_add        TargetObject, EventType CreateKey            (registry_event: all three)
//   registry_delete     TargetObject, EventType DeleteKey / DeleteValue
//   file_event          TargetFilename, Image          (files created / overwritten)
//   file_delete         TargetFilename, Image          file_rename: SourceFilename, TargetFilename
//   image_load          ImageLoaded, Image
//   dns_query           QueryName, QueryResults, Image
//   network_connection  DestinationIp, DestinationPort, Initiated, Image
//   ps_script           ScriptBlockText (the deobfuscated script AMSI saw), Path
// Supported: field modifiers contains / startswith / endswith / all / re / windash / cidr / exists /
// gt / gte / lt / lte, wildcards (* ?), value lists, null, keyword lists, and conditions with
// and / or / not, parentheses, "1 of" / "all of" selection*, "them". A rule using anything else
// (aggregations "| count()", base64offset, unknown modifiers ...) is not loaded, with the reason.
// Rules: rules\sigma\*.yml next to winbox.exe (sub-folders too).
#pragma once
#include <map>
#include <memory>
#include <string>
#include <vector>

struct SigmaEvent {
    std::string                        category;  // process_creation, registry_set ...
    std::map<std::string, std::string> fields;    // lower-case field name -> value (UTF-8)
    unsigned long                      pid = 0;
    std::string                        summary;   // for the indicator text
};

struct SigmaRule;  // compiled (sigma.cpp)

struct SigmaMatch {
    std::string title, id, level, attack;  // attack: T1059.001,T1027
    int         severity = 1;              // WinBox's: 1 low, 2 medium, 3 high
    unsigned    count = 0;
    unsigned long pid = 0;
    std::string example;                   // the first matching event's summary
};

class SigmaEngine {
public:
    SigmaEngine();
    ~SigmaEngine();
    // Every *.yml / *.yaml under dir. Rules that cannot be used are listed in Skipped().
    void LoadDirectory(const std::wstring& dir);
    bool LoadText(const std::string& yaml, const std::string& origin);  // false: skipped (reason recorded)
    size_t Loaded() const;
    const std::vector<std::pair<std::string, std::string>>& Skipped() const { return skipped_; }  // origin, reason
    std::vector<SigmaMatch> Run(const std::vector<SigmaEvent>& events) const;

private:
    std::vector<std::unique_ptr<SigmaRule>>          rules_;
    std::vector<std::pair<std::string, std::string>> skipped_;
};

// WinBox's session -> Sigma events: events.jsonl plus the scripts AMSI saw (evidence\scripts).
// The root process (started by WinBox, not by an event) is given explicitly - the parent of what
// it starts. rootEvent: its own start is a process_creation too. Only when WinBox opened a document
// with an application (Word, Reader ...) - how a victim opens it; where the analyst keeps a sample
// is not the sample's behaviour.
std::vector<SigmaEvent> SigmaEventsFromSession(const std::wstring& sessionDir, unsigned long rootPid, const std::wstring& rootImage,
                                               const std::wstring& rootCommandLine, bool rootEvent = true);
// The same for events.jsonl's text (no scripts) - what the fuzzer feeds.
std::vector<SigmaEvent> SigmaEventsFromText(const std::string& jsonl, unsigned long rootPid, const std::wstring& rootImage,
                                            const std::wstring& rootCommandLine, bool rootEvent = true);
