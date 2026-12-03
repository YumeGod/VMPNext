#ifdef WIN
#include <crtdbg.h> /* Heap verifying */
#endif


int main(int argc, char **argv)
{
#ifdef WIN
	/* Set up heap verifying. */
	_CrtSetDbgFlag(_CrtSetDbgFlag( _CRTDBG_REPORT_FLAG ) | _CRTDBG_LEAK_CHECK_DF);
#endif

	testing::InitGoogleTest(&argc, argv);
	return RUN_ALL_TESTS();
}
