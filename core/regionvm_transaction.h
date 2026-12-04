#ifndef REGIONVM_TRANSACTION_H
#define REGIONVM_TRANSACTION_H

#ifdef _WIN32

#include <functional>
#include <memory>
#include <string>
#include <windows.h>

namespace regionvm {

struct TargetState {
	enum class Observation { Unobserved, Absent, Present };
	Observation observation = Observation::Unobserved;
	FILE_ID_INFO identity{};
	LARGE_INTEGER write_time{};
	LARGE_INTEGER change_time{};
	LARGE_INTEGER size{};
	bool exists() const { return observation == Observation::Present; }
};

struct TransactionFailure {
	const char *operation = nullptr;
	DWORD win32_error = ERROR_SUCCESS;
};

class RegionVMTransaction {
public:
	using Validator = std::function<bool(HANDLE, std::string &)>;

	RegionVMTransaction();
	~RegionVMTransaction();
	RegionVMTransaction(const RegionVMTransaction &) = delete;
	RegionVMTransaction &operator=(const RegionVMTransaction &) = delete;

	bool Begin(const std::string &target, std::string &error);
	const std::string &staged_path() const;
	const TargetState &original_target() const { return original_target_; }
	const TransactionFailure &failure() const { return failure_; }

	// The caller owns the returned handle and must flush and close its stream before Seal.
	HANDLE DuplicateWriter(std::string &error);
	bool Seal(std::string &error);

	// The borrowed validator handle is read-only and starts at offset zero.
	bool Publish(const Validator &verify, std::string &error, const std::function<void()> &before_replace = {});

private:
	struct State;
	std::unique_ptr<State> state_;
	TargetState original_target_;
	TransactionFailure failure_;
};

} // namespace regionvm

#endif
#endif
