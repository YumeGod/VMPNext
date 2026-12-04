#include "../core/objects.h"
#include "../core/osutils.h"
#include "../core/streams.h"
#include "../core/files.h"
#include "../core/core.h"
#include "../core/regionvm_report.h"
#include "../core/script.h"
#include "../core/lang.h"
#include "console.h"
#include "main.h"

#ifdef _WIN32
namespace {

SRWLOCK cancellation_lock = SRWLOCK_INIT;
CompileCancellation *active_cancellation = nullptr;

BOOL WINAPI HandleCompilationInterrupt(DWORD event)
{
	if (event != CTRL_C_EVENT && event != CTRL_BREAK_EVENT)
		return FALSE;
	AcquireSRWLockShared(&cancellation_lock);
	// A second interrupt can still stop a long-running operation before publication.
	const BOOL handled = !active_cancellation ||
		active_cancellation->Request() != CompileCancellation::RequestResult::AlreadyRequested;
	ReleaseSRWLockShared(&cancellation_lock);
	return handled;
}

class ScopedCompilationInterrupts
{
public:
	~ScopedCompilationInterrupts()
	{
		if (!installed_)
			return;
		SetConsoleCtrlHandler(HandleCompilationInterrupt, FALSE);
		AcquireSRWLockExclusive(&cancellation_lock);
		active_cancellation = nullptr;
		ReleaseSRWLockExclusive(&cancellation_lock);
	}

	CompileCancellation *Install()
	{
		AcquireSRWLockExclusive(&cancellation_lock);
		installed_ = !active_cancellation && SetConsoleCtrlHandler(HandleCompilationInterrupt, TRUE);
		if (installed_)
			active_cancellation = &cancellation_;
		ReleaseSRWLockExclusive(&cancellation_lock);
		return installed_ ? &cancellation_ : nullptr;
	}

private:
	CompileCancellation cancellation_;
	bool installed_ = false;
};

} // namespace
#endif

#ifdef VMP_GNU
int main(int argc, const char *argv[])
#else

int wmain(int argc, wchar_t *argv[])
#endif
{
	std::vector<std::string> args;
	for (int i = 0; i < argc; i++) {
#ifdef VMP_GNU
		args.push_back(argv[i]);
#else
		args.push_back(os::ToUTF8(argv[i]));
#endif
	}
	return ConsoleApplication(args).Run();
}

/**
 * ConsoleApplication
 */

ConsoleApplication::ConsoleApplication(const std::vector<std::string> &args)
	: args_(args)
{
	log_ << string_format("%s v %s (build %s) %s", Core::edition(), Core::version(), Core::build(), Core::copyright()) << endl;
}

static bool checkdate(int y, int m, int d)
{
	if (m < 1 || m > 12)
		return false;

	int max_days;
	if (m == 4 || m == 6 || m == 9 || m == 11)
		max_days = 30;
	else if (m == 2)
		max_days = (((y % 4 == 0) && (y % 100 != 0)) || (y % 400 == 0)) ? 29 : 28;
	else
		max_days = 31;
	return (d >= 1 && d <= max_days);
}

int ConsoleApplication::Run()
{
	bool is_registered = false;
	{
		VMProtectSerialNumberData serial_data;
		if (VMProtectSetSerialNumber(VMProtectDecryptStringA("SerialNumber")) == SERIAL_STATE_SUCCESS && VMProtectGetSerialNumberData(&serial_data, sizeof(serial_data))) {
			if (Core::check_license_edition(serial_data)) {
				log_ << string_format("%s: %s [%s], %s", language[lsRegisteredTo].c_str(), 
					os::ToUTF8(serial_data.wUserName).c_str(), os::ToUTF8(serial_data.wEMail).c_str(), (serial_data.bUserData[0] & 1) ? "Personal License" : "Company License") << endl;
				is_registered = true;
			} else {
				VMProtectSetSerialNumber(NULL);
			}
		}
	}
	if (!is_registered) {
		log_ << language[lsUnregisteredVersion] << endl;
	}
	log_ << endl;

	if (args_.size() < 2) {
		log_ << string_format("%s: %s %s [%s] [-pf %s] [-sf %s] [-lf %s] [-bd %s] [-wm %s] [-we] [-rvm-report <directory>]",
								language[lsUsage].c_str(),
								os::ExtractFileName(args_[0].c_str()).c_str(),
								language[lsFile].c_str(),
								language[lsOutputFile].c_str(),
								language[lsProjectFile].c_str(),
								language[lsScriptFile].c_str(),
								language[lsLicensingParametersFile].c_str(),
								language[lsBuildDate].c_str(),
								language[lsWatermark].c_str()
								) << endl;
		return 1;
	}

	std::string input_file_name;
	std::string output_file_name;
	std::string project_file_name;
	std::string script_file_name;
	std::string watermark_name;
	std::string licensing_params_file_name;
	std::string regionvm_report_root;
	uint32_t build_date = 0;
	//std::string invalid_param;
	for (size_t i = 1; i < args_.size(); i++) {
		std::string param = args_[i];
		bool is_last = (i == args_.size() - 1);

		bool invalid_value = false;
		if (param == "-pf") {
			if (is_last)
				invalid_value = true;
			else
				project_file_name = args_[++i];
		} else if (param == "-sf") {
			if (is_last)
				invalid_value = true;
			else
				script_file_name = args_[++i];
		} else if (param == "-wm") {
			if (is_last)
				invalid_value = true;
			else
				watermark_name = args_[++i];
		} else if (param == "-lf") {
			if (is_last)
				invalid_value = true;
			else
				licensing_params_file_name = args_[++i];
		} else if (param == "-bd") {
			if (is_last)
				invalid_value = true;
			else {
				int y, m, d;
				if (sscanf_s(args_[++i].c_str(), "%04d-%02d-%02d", &y, &m, &d) == 3 && checkdate(y, m, d))
					build_date = (y << 16) + (static_cast<uint8_t>(m) << 8) + static_cast<uint8_t>(d);
				else
					invalid_value = true;
			}
		} else if (param == "-we") {
			log_.set_warnings_as_errors(true);
		} else if (param == "-rvm-report") {
			if (is_last || args_[i + 1].empty())
				invalid_value = true;
			else
				regionvm_report_root = args_[++i];
		} else {
			switch (i) {
			case 1:
				input_file_name = param;
				break;
			case 2:
				output_file_name = param;
				break;
			}
		}

		if (invalid_value) {
			log_.Notify(mtError, NULL, string_format(language[lsInvalidParameterValue].c_str(), param.c_str()));
			return 1;
		}
	}

	std::string current_path = os::GetCurrentPath();
	if (!input_file_name.empty())
		input_file_name = os::CombinePaths(current_path.c_str(), input_file_name.c_str());
	if (!project_file_name.empty()) {
		project_file_name = os::CombinePaths(current_path.c_str(), project_file_name.c_str());
		if (!os::FileExists(project_file_name.c_str())) {
			log_.Notify(mtError, NULL, string_format(language[lsFileNotFound].c_str(), project_file_name.c_str()));
			return 1;
		}
	}
	if (!licensing_params_file_name.empty()) {
		licensing_params_file_name = os::CombinePaths(current_path.c_str(), licensing_params_file_name.c_str());
		if (!os::FileExists(licensing_params_file_name.c_str())) {
			log_.Notify(mtError, NULL, string_format(language[lsFileNotFound].c_str(), licensing_params_file_name.c_str()));
			return 1;
		}
	}

	Core core(&log_);
	if (!regionvm_report_root.empty())
		regionvm_report_root = os::CombinePaths(current_path.c_str(), regionvm_report_root.c_str());
	core.SetRegionVMReportRoot(regionvm_report_root);
#ifdef _WIN32
	ScopedCompilationInterrupts interrupts;
#endif
	try {
		if (!core.Open(input_file_name, project_file_name, licensing_params_file_name)) {
			core.WriteRegionVMReport();
			return 1;
		}

		if (!output_file_name.empty())
			core.set_output_file_name(os::CombinePaths(current_path.c_str(), output_file_name.c_str()));

		if (!script_file_name.empty()) {
			script_file_name = os::CombinePaths(current_path.c_str(), script_file_name.c_str());
			if (!core.script()->LoadFromFile(script_file_name)) {
				std::string message = string_format(language[os::FileExists(script_file_name.c_str()) ? lsOpenFileError : lsFileNotFound].c_str(), script_file_name.c_str());
				if (core.regionvm_result().requested) {
					core.Notify(mtError, NULL, "[regionvm-script-input-failed] Unable to load the external script");
					core.WriteRegionVMReport();
				} else {
					log_.Notify(mtError, NULL, message);
				}
				return 1;
			}
		}

		if (!watermark_name.empty())
			core.set_watermark_name(watermark_name);

		if (build_date)
			core.licensing_manager()->set_build_date(build_date);

		CompileCancellation *cancellation = nullptr;
#ifdef _WIN32
		if (core.regionvm_result().requested)
			cancellation = interrupts.Install();
#endif
		if (!core.Compile(cancellation))
			return 1;

	} catch (abort_error & /*error*/) {
		core.WriteRegionVMReport();
		return 1;
	} catch (std::runtime_error &error) {
		if (error.what())
			log_.Notify(mtError, NULL, error.what());
		core.WriteRegionVMReport();
		return 1;
	}

	log_ << endl << language[lsCompiled] << endl;
	return 0;
}
