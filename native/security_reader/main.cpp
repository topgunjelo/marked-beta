// Marked one-time Windows Security log reader. No files, credentials or SQLite access.
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0602
#include <windows.h>
#include <winevt.h>
#include <cwchar>
#include <string>
#include <vector>

constexpr DWORD max_records = 5000;
constexpr DWORD max_record_bytes = 1024 * 1024;
constexpr DWORD max_total_bytes = 64 * 1024 * 1024;

struct Handle {
    HANDLE value;
    ~Handle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};
struct Event {
    EVT_HANDLE value;
    ~Event() { if (value) EvtClose(value); }
};

bool send_bytes(HANDLE pipe, HANDLE caller, const void* data, DWORD size) {
    Handle ready{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    if (!ready.value) return false;
    OVERLAPPED op{};
    op.hEvent = ready.value;
    DWORD written = 0;
    if (!WriteFile(pipe, data, size, &written, &op)) {
        if (GetLastError() != ERROR_IO_PENDING) return false;
        HANDLE wait[] = {ready.value, caller};
        if (WaitForMultipleObjects(2, wait, FALSE, 15000) != WAIT_OBJECT_0) {
            CancelIoEx(pipe, &op);
            GetOverlappedResult(pipe, &op, &written, TRUE);
            return false;
        }
        if (!GetOverlappedResult(pipe, &op, &written, FALSE)) return false;
    }
    return written == size;
}

DWORD read_security(HANDLE pipe, HANDLE caller, unsigned days) {
    // Only the numeric period is variable. Windows evaluates the allowlist before rendering.
    const std::wstring query =
        L"*[System[TimeCreated[timediff(@SystemTime) >= 0 and timediff(@SystemTime) <= " +
        std::to_wstring(86400000ULL * days) +
        L"] and ((Provider[@Name='Microsoft-Windows-Security-Auditing'] and "
        L"(EventID=4616 or EventID=4624 or EventID=4625 or EventID=4634 or EventID=4647 or EventID=4800 or "
        L"EventID=4801 or EventID=4688)) or (Provider[@Name='Microsoft-Windows-Eventlog'] "
        L"and EventID=1102))]]";
    Event events{EvtQuery(nullptr, L"Security", query.c_str(), EvtQueryChannelPath | EvtQueryReverseDirection)};
    if (!events.value) return GetLastError();
    DWORD total = 0;
    bool incomplete = false;
    for (DWORD n = 0; n <= max_records; ++n) {
        Event row{};
        DWORD count = 0;
        if (!EvtNext(events.value, 1, &row.value, 3000, 0, &count)) {
            const DWORD error = GetLastError();
            if (error == ERROR_NO_MORE_ITEMS) return incomplete ? ERROR_PARTIAL_COPY : ERROR_SUCCESS;
            return error;
        }
        if (n == max_records) break;
        DWORD bytes = 0, properties = 0;
        EvtRender(nullptr, row.value, EvtRenderEventXml, 0, nullptr, &bytes, &properties);
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || bytes < 4 || bytes > max_record_bytes) {
            incomplete = true;
            continue;
        }
        if (bytes > max_total_bytes - total) break;
        std::vector<wchar_t> xml((bytes + 1) / 2);
        if (!EvtRender(nullptr, row.value, EvtRenderEventXml, bytes, xml.data(), &bytes, &properties)) {
            incomplete = true;
            continue;
        }
        bytes -= sizeof(wchar_t); // exclude terminating NUL from UTF-16LE payload
        if (!send_bytes(pipe, caller, &bytes, sizeof(bytes)) ||
            !send_bytes(pipe, caller, xml.data(), bytes)) return ERROR_BROKEN_PIPE;
        total += bytes;
    }
    return ERROR_MORE_DATA;
}

int wmain(int argc, wchar_t** argv) {
    if (argc != 4 || wcslen(argv[1]) != 32 || wcsspn(argv[1], L"0123456789abcdef") != 32)
        return ERROR_INVALID_PARAMETER;
    if (wcslen(argv[2]) > 10 || !*argv[2] || wcsspn(argv[2], L"0123456789") != wcslen(argv[2]) ||
        wcslen(argv[3]) > 3 || !*argv[3] || wcsspn(argv[3], L"0123456789") != wcslen(argv[3]))
        return ERROR_INVALID_PARAMETER;
    const DWORD pid = wcstoul(argv[2], nullptr, 10);
    const unsigned days = wcstoul(argv[3], nullptr, 10);
    if (!pid || !days || days > 365) return ERROR_INVALID_PARAMETER;
    DWORD a = 0, b = 0;
    Handle caller{OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)};
    if (!caller.value || !ProcessIdToSessionId(pid, &a) || !ProcessIdToSessionId(GetCurrentProcessId(), &b) ||
        a != b) return ERROR_ACCESS_DENIED;
    const std::wstring name = std::wstring(LR"(\\.\pipe\Marked-Security-)") + argv[1];
    Handle pipe{CreateFileW(name.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                           FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS, nullptr)};
    ULONG server = 0;
    if (pipe.value == INVALID_HANDLE_VALUE || !GetNamedPipeServerProcessId(pipe.value, &server) ||
        server != pid || WaitForSingleObject(caller.value, 0) != WAIT_TIMEOUT) return ERROR_ACCESS_DENIED;
    return static_cast<int>(read_security(pipe.value, caller.value, days));
}
