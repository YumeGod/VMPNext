#ifndef REGIONVM_TRANSACTION_H
#define REGIONVM_TRANSACTION_H

#ifdef _WIN32

#include <functional>
#include <memory>
#include <string>
#include <windows.h>

namespace regionvm {

class RegionVMTransaction {
public:
	using Validator = std::function<bool(HANDLE, std::string &)>;

	RegionVMTransaction();
	~RegionVMTransaction();
	RegionVMTransaction(const RegionVMTransaction &) = delete;
	RegionVMTransaction &operator=(const RegionVMTransaction &) = delete;

	bool Begin(const std::string &target, std::string &error);
	const std::string &staged_path() const;

	// The caller owns the returned handle and must flush and close its stream before Seal.
	HANDLE DuplicateWriter(std::string &error);
	bool Seal(std::string &error);

	// The borrowed validator handle is read-only and starts at offset zero.
	bool Publish(const Validator &verify, std::string &error);

private:
	struct State;
	std::unique_ptr<State> state_;
};

} // namespace regionvm

#endif
#endif
