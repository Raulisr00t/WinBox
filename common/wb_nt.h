// wb_nt.h - native API definitions not provided by the public SDK headers.
#pragma once
#include <windows.h>
#include <winternl.h>

#ifndef NT_SUCCESS
#define NT_SUCCESS(s) (((NTSTATUS)(s)) >= 0)
#endif

#define WB_STATUS_SUCCESS ((NTSTATUS)0x00000000L)

// ---- Loader DLL notifications (ntdll!LdrRegisterDllNotification) ----
#define LDR_DLL_NOTIFICATION_REASON_LOADED   1
#define LDR_DLL_NOTIFICATION_REASON_UNLOADED 2

typedef struct _WB_LDR_DLL_NOTIFICATION_DATA {
    ULONG            Flags;
    PCUNICODE_STRING FullDllName;
    PCUNICODE_STRING BaseDllName;
    PVOID            DllBase;
    ULONG            SizeOfImage;
} WB_LDR_DLL_NOTIFICATION_DATA;

typedef VOID(CALLBACK* WB_LDR_DLL_NOTIFICATION_FUNCTION)(
    ULONG Reason, const WB_LDR_DLL_NOTIFICATION_DATA* Data, PVOID Context);

typedef NTSTATUS(NTAPI* WB_LdrRegisterDllNotification_t)(
    ULONG Flags, WB_LDR_DLL_NOTIFICATION_FUNCTION Callback, PVOID Context, PVOID* Cookie);

// ---- Native API not declared by winternl.h (prototypes as in phnt) ----
#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034L)
#endif
#define WB_STATUS_NETWORK_UNREACHABLE ((NTSTATUS)0xC000023CL)

typedef enum _WB_KEY_VALUE_INFORMATION_CLASS {
    WbKeyValueBasicInformation = 0,
    WbKeyValueFullInformation = 1,
} WB_KEY_VALUE_INFORMATION_CLASS;

typedef struct _WB_KEY_VALUE_FULL_INFORMATION {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataOffset;
    ULONG DataLength;
    ULONG NameLength;
    WCHAR Name[1];
} WB_KEY_VALUE_FULL_INFORMATION;

typedef struct _WB_FILE_RENAME_INFORMATION {
    union {
        BOOLEAN ReplaceIfExists;
        ULONG   Flags;
    };
    HANDLE RootDirectory;
    ULONG  FileNameLength;
    WCHAR  FileName[1];
} WB_FILE_RENAME_INFORMATION;

extern "C" {
NTSYSAPI NTSTATUS NTAPI NtOpenKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes);
NTSYSAPI NTSTATUS NTAPI NtCreateKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
                                    ULONG TitleIndex, PUNICODE_STRING Class, ULONG CreateOptions, PULONG Disposition);
NTSYSAPI NTSTATUS NTAPI NtEnumerateValueKey(HANDLE KeyHandle, ULONG Index, WB_KEY_VALUE_INFORMATION_CLASS KeyValueInformationClass,
                                            PVOID KeyValueInformation, ULONG Length, PULONG ResultLength);
NTSYSAPI NTSTATUS NTAPI NtSetValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName, ULONG TitleIndex, ULONG Type,
                                      PVOID Data, ULONG DataSize);
NTSYSAPI NTSTATUS NTAPI NtDeleteKey(HANDLE KeyHandle);
NTSYSAPI NTSTATUS NTAPI NtDeleteValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName);
NTSYSAPI NTSTATUS NTAPI NtQueryValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName, ULONG KeyValueInformationClass,
                                        PVOID KeyValueInformation, ULONG Length, PULONG ResultLength);
NTSYSAPI NTSTATUS NTAPI NtEnumerateKey(HANDLE KeyHandle, ULONG Index, ULONG KeyInformationClass,
                                       PVOID KeyInformation, ULONG Length, PULONG ResultLength);
NTSYSAPI NTSTATUS NTAPI NtQueryDirectoryFile(HANDLE FileHandle, HANDLE Event, PVOID ApcRoutine, PVOID ApcContext,
                                             PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length,
                                             ULONG FileInformationClass, BOOLEAN ReturnSingleEntry,
                                             PUNICODE_STRING FileName, BOOLEAN RestartScan);
}

#define WB_STATUS_NO_MORE_FILES   ((NTSTATUS)0x80000006L)
#define WB_STATUS_NO_SUCH_FILE    ((NTSTATUS)0xC000000FL)
#define WB_STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023L)
#define WB_SL_RESTART_SCAN        0x01
#define WB_SL_RETURN_SINGLE_ENTRY 0x02
#define WB_SL_INDEX_SPECIFIED     0x04

#define WbKeyBasicInformation 0
typedef struct _WB_KEY_BASIC_INFORMATION {
    LARGE_INTEGER LastWriteTime;
    ULONG         TitleIndex;
    ULONG         NameLength;
    WCHAR         Name[1];
} WB_KEY_BASIC_INFORMATION;

// ---- Misc constants ----
#define WB_THREAD_CREATE_FLAGS_CREATE_SUSPENDED 0x00000001

// FILE_INFORMATION_CLASS values we decode
#define WB_FileBasicInformation          4
#define WB_FileRenameInformation         10
#define WB_FileDispositionInformation    13
#define WB_FileDispositionInformationEx  64
#define WB_FileRenameInformationEx       65

// PROCESSINFOCLASS values we decode
#define WB_ProcessBasicInformation       0
#define WB_ProcessDebugPort              7
#define WB_ProcessDebugObjectHandle      30
#define WB_ProcessDebugFlags             31

// THREADINFOCLASS
#define WB_ThreadHideFromDebugger        17

// SYSTEM_INFORMATION_CLASS
#define WB_SystemProcessInformation         5
#define WB_SystemModuleInformation          11
#define WB_SystemKernelDebuggerInformation  35
#define WB_SystemFirmwareTableInformation   76
#define WB_SystemCodeIntegrityInformation   103

// AFD (Winsock kernel driver) IOCTLs, device type FILE_DEVICE_NETWORK (0x12)
#define WB_IOCTL_AFD_BIND           0x00012003
#define WB_IOCTL_AFD_CONNECT        0x00012007
#define WB_IOCTL_AFD_SEND           0x0001201F
#define WB_IOCTL_AFD_SEND_DATAGRAM  0x00012023
#define WB_IOCTL_AFD_SUPER_CONNECT  0x000120C7
