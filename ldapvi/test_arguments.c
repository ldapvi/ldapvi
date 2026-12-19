/* -*- show-trailing-whitespace: t; indent-tabs: t -*-
 * Tests for arguments.c - command-line and profile argument parsing.
 *
 * Regression tests for the --base override fix: when both a profile
 * and the command line specify --base, the CLI bases should replace
 * (not append to) the profile bases.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "common.h"
#include "test_harness.h"

/*
 * test_home_dir is defined in test_stubs.c.  Setting it redirects
 * home_filename() to a temporary directory without touching $HOME.
 */
extern char *test_home_dir;

/*
 * Helpers: create a temporary directory with a .ldapvirc profile.
 */
static char tmpdir_template[] = "/tmp/ldapvi-test-XXXXXX";
static char tmpdir[sizeof(tmpdir_template)];

static void
setup_profile(const char *content)
{
	char path[512];
	FILE *f;

	strcpy(tmpdir, tmpdir_template);
	if (!mkdtemp(tmpdir)) abort();
	test_home_dir = tmpdir;

	snprintf(path, sizeof(path), "%s/.ldapvirc", tmpdir);
	f = fopen(path, "w");
	if (f) {
		fputs(content, f);
		fclose(f);
	}
}

static void
setup_no_profile(void)
{
	strcpy(tmpdir, tmpdir_template);
	if (!mkdtemp(tmpdir)) abort();
	test_home_dir = tmpdir;
	/* no .ldapvirc created */
}

static void
teardown(void)
{
	char path[512];

	snprintf(path, sizeof(path), "%s/.ldapvirc", tmpdir);
	unlink(path);
	rmdir(tmpdir);
	test_home_dir = NULL;
}

static void
run_parse(const char **argv, int argc, cmdline *result, GPtrArray *ctrls)
{
	init_cmdline(result);
	parse_arguments(argc, argv, result, ctrls);
}

static void
cleanup_parse(cmdline *result, GPtrArray *ctrls)
{
	while (ctrls->len) {
		LDAPControl *control = g_ptr_array_index(ctrls, 0);
		g_ptr_array_remove_index(ctrls, 0);
		free(control);
	}
	free_cmdline(result);
	g_ptr_array_free(ctrls, 1);
}

static int
check_ldap_authzid(cmdline *result, GPtrArray *ctrls, const char *identity)
{
	LDAPControl *control;

	ASSERT_STREQ(result->bind_options.ldap_authzid, identity);
	ASSERT_INT_EQ((int) ctrls->len, 1);
	control = g_ptr_array_index(ctrls, 0);
	ASSERT_NOT_NULL(control);
	ASSERT_STREQ(control->ldctl_oid, LDAP_CONTROL_PROXY_AUTHZ);
	ASSERT_INT_EQ(control->ldctl_iscritical, 1);
	ASSERT_INT_EQ((int) control->ldctl_value.bv_len, (int) strlen(identity));
	ASSERT_STREQ(control->ldctl_value.bv_val, identity);
	return 1;
}


/*
 * Test 1: CLI --base only, no profile.
 * basedns should contain exactly the CLI base.
 */
static int test_cli_base_no_profile(void)
{
	cmdline result;
	GPtrArray *ctrls = g_ptr_array_new();
	const char *argv[] = {"ldapvi", "--base", "dc=cli,dc=com", NULL};

	setup_no_profile();
	run_parse(argv, 3, &result, ctrls);

	ASSERT_INT_EQ((int) result.basedns->len, 1);
	ASSERT_STREQ(g_ptr_array_index(result.basedns, 0), "dc=cli,dc=com");

	cleanup_parse(&result, ctrls);
	teardown();
	return 1;
}


/*
 * Test 2: Profile base only, no CLI --base.
 * basedns should contain the profile base.
 */
static int test_profile_base_no_cli(void)
{
	cmdline result;
	GPtrArray *ctrls = g_ptr_array_new();
	const char *argv[] = {"ldapvi", "--profile", "myprofile", NULL};

	setup_profile(
		"profile: myprofile\n"
		"base: dc=profile,dc=com\n"
		"\n"
	);
	run_parse(argv, 3, &result, ctrls);

	ASSERT_INT_EQ((int) result.basedns->len, 1);
	ASSERT_STREQ(g_ptr_array_index(result.basedns, 0),
		      "dc=profile,dc=com");

	cleanup_parse(&result, ctrls);
	teardown();
	return 1;
}


/*
 * Test 3: Profile base AND CLI --base.
 * The CLI base should replace the profile base (regression test).
 */
static int test_cli_base_overrides_profile(void)
{
	cmdline result;
	GPtrArray *ctrls = g_ptr_array_new();
	const char *argv[] = {"ldapvi", "--profile", "myprofile",
			      "--base", "dc=cli,dc=com", NULL};

	setup_profile(
		"profile: myprofile\n"
		"base: dc=profile,dc=com\n"
		"\n"
	);
	run_parse(argv, 5, &result, ctrls);

	ASSERT_INT_EQ((int) result.basedns->len, 1);
	ASSERT_STREQ(g_ptr_array_index(result.basedns, 0), "dc=cli,dc=com");

	cleanup_parse(&result, ctrls);
	teardown();
	return 1;
}


/*
 * Test 4: Profile with multiple bases AND CLI --base.
 * All profile bases should be replaced by the CLI base.
 */
static int test_cli_base_overrides_multiple_profile_bases(void)
{
	cmdline result;
	GPtrArray *ctrls = g_ptr_array_new();
	const char *argv[] = {"ldapvi", "--profile", "myprofile",
			      "--base", "dc=cli,dc=com", NULL};

	setup_profile(
		"profile: myprofile\n"
		"base: dc=one,dc=com\n"
		"base: dc=two,dc=com\n"
		"base: dc=three,dc=com\n"
		"\n"
	);
	run_parse(argv, 5, &result, ctrls);

	ASSERT_INT_EQ((int) result.basedns->len, 1);
	ASSERT_STREQ(g_ptr_array_index(result.basedns, 0), "dc=cli,dc=com");

	cleanup_parse(&result, ctrls);
	teardown();
	return 1;
}


/*
 * Test 5: Multiple CLI --base options override profile base.
 * All CLI bases should be present; profile bases gone.
 */
static int test_multiple_cli_bases_override_profile(void)
{
	cmdline result;
	GPtrArray *ctrls = g_ptr_array_new();
	const char *argv[] = {"ldapvi", "--profile", "myprofile",
			      "--base", "dc=a,dc=com",
			      "--base", "dc=b,dc=com", NULL};

	setup_profile(
		"profile: myprofile\n"
		"base: dc=profile,dc=com\n"
		"\n"
	);
	run_parse(argv, 7, &result, ctrls);

	ASSERT_INT_EQ((int) result.basedns->len, 2);
	ASSERT_STREQ(g_ptr_array_index(result.basedns, 0), "dc=a,dc=com");
	ASSERT_STREQ(g_ptr_array_index(result.basedns, 1), "dc=b,dc=com");

	cleanup_parse(&result, ctrls);
	teardown();
	return 1;
}


/*
 * Test 6: Multiple CLI --base options without a profile.
 * All should be present.
 */
static int test_multiple_cli_bases_no_profile(void)
{
	cmdline result;
	GPtrArray *ctrls = g_ptr_array_new();
	const char *argv[] = {"ldapvi",
			      "--base", "dc=x,dc=com",
			      "--base", "dc=y,dc=com", NULL};

	setup_no_profile();
	run_parse(argv, 5, &result, ctrls);

	ASSERT_INT_EQ((int) result.basedns->len, 2);
	ASSERT_STREQ(g_ptr_array_index(result.basedns, 0), "dc=x,dc=com");
	ASSERT_STREQ(g_ptr_array_index(result.basedns, 1), "dc=y,dc=com");

	cleanup_parse(&result, ctrls);
	teardown();
	return 1;
}


/*
 * Test 7: No base specified anywhere.
 * basedns should be empty.
 */
static int test_no_base_anywhere(void)
{
	cmdline result;
	GPtrArray *ctrls = g_ptr_array_new();
	const char *argv[] = {"ldapvi", NULL};

	setup_no_profile();
	run_parse(argv, 1, &result, ctrls);

	ASSERT_INT_EQ((int) result.basedns->len, 0);

	cleanup_parse(&result, ctrls);
	teardown();
	return 1;
}


/*
 * Test 8: Default profile (no --profile flag) with base.
 * Should pick up the "default" profile's base.
 */
static int test_default_profile_base(void)
{
	cmdline result;
	GPtrArray *ctrls = g_ptr_array_new();
	const char *argv[] = {"ldapvi", NULL};

	setup_profile(
		"profile: default\n"
		"base: dc=default,dc=com\n"
		"\n"
	);
	run_parse(argv, 1, &result, ctrls);

	ASSERT_INT_EQ((int) result.basedns->len, 1);
	ASSERT_STREQ(g_ptr_array_index(result.basedns, 0),
		      "dc=default,dc=com");

	cleanup_parse(&result, ctrls);
	teardown();
	return 1;
}


/*
 * Test 9: CLI --base overrides default profile base.
 */
static int test_cli_base_overrides_default_profile(void)
{
	cmdline result;
	GPtrArray *ctrls = g_ptr_array_new();
	const char *argv[] = {"ldapvi", "--base", "dc=cli,dc=com", NULL};

	setup_profile(
		"profile: default\n"
		"base: dc=default,dc=com\n"
		"\n"
	);
	run_parse(argv, 3, &result, ctrls);

	ASSERT_INT_EQ((int) result.basedns->len, 1);
	ASSERT_STREQ(g_ptr_array_index(result.basedns, 0), "dc=cli,dc=com");

	cleanup_parse(&result, ctrls);
	teardown();
	return 1;
}

static int test_string_ownership(void)
{
	cmdline result;
	GPtrArray *ctrls = g_ptr_array_new();
	const char *argv[] = {
		"ldapvi", "--host", "ldap://example.com",
		"--user", "cn=admin,dc=example,dc=com",
		"(objectClass=person)", "cn", "sn", NULL
	};

	setup_no_profile();
	run_parse(argv, 8, &result, ctrls);

	ASSERT_STREQ(result.server, "ldap://example.com");
	ASSERT_STREQ(result.bind_options.user, "cn=admin,dc=example,dc=com");
	ASSERT_STREQ(result.filter, "(objectClass=person)");
	ASSERT_NOT_NULL(result.attrs);
	ASSERT_STREQ(result.attrs[0], "cn");
	ASSERT_STREQ(result.attrs[1], "sn");
	ASSERT_NULL(result.attrs[2]);

	cleanup_parse(&result, ctrls);
	teardown();
	return 1;
}

static int test_ldap_authzid_default(void)
{
	cmdline result;
	GPtrArray *ctrls = g_ptr_array_new();
	const char *argv[] = {"ldapvi", NULL};

	memset(&result, 0xa5, sizeof(result));
	setup_no_profile();
	run_parse(argv, 1, &result, ctrls);

	ASSERT_NULL(result.bind_options.ldap_authzid);
	ASSERT_INT_EQ((int) ctrls->len, 0);

	cleanup_parse(&result, ctrls);
	teardown();
	return 1;
}

static int test_ldap_authzid_cli(void)
{
	cmdline result;
	GPtrArray *ctrls = g_ptr_array_new();
	const char *identity = "dn:cn=admin,dc=example,dc=org";
	const char *argv[] = {"ldapvi", "-x", identity, NULL};

	setup_no_profile();
	run_parse(argv, 3, &result, ctrls);

	ASSERT(check_ldap_authzid(&result, ctrls, identity));

	cleanup_parse(&result, ctrls);
	teardown();
	return 1;
}

static int test_ldap_authzid_profile(void)
{
	cmdline result;
	GPtrArray *ctrls = g_ptr_array_new();
	const char *identity = "dn:cn=profile,dc=example,dc=org";
	const char *argv[] = {"ldapvi", NULL};

	setup_profile(
		"profile: default\n"
		"ldap-authzid: dn:cn=profile,dc=example,dc=org\n"
		"\n"
	);
	run_parse(argv, 1, &result, ctrls);

	ASSERT(check_ldap_authzid(&result, ctrls, identity));

	cleanup_parse(&result, ctrls);
	teardown();
	return 1;
}

static int test_ldap_authzid_last_option_wins(void)
{
	cmdline result;
	GPtrArray *ctrls = g_ptr_array_new();
	const char *identity = "dn:cn=second,dc=example,dc=org";
	const char *argv[] = {
		"ldapvi", "-x", "dn:cn=first,dc=example,dc=org",
		"-x", identity, NULL
	};

	setup_no_profile();
	run_parse(argv, 5, &result, ctrls);

	ASSERT(check_ldap_authzid(&result, ctrls, identity));

	cleanup_parse(&result, ctrls);
	teardown();
	return 1;
}

static int test_ldap_authzid_cli_overrides_profile(void)
{
	cmdline result;
	GPtrArray *ctrls = g_ptr_array_new();
	const char *identity = "dn:cn=cli,dc=example,dc=org";
	const char *argv[] = {
		"ldapvi", "--profile", "myprofile", "-x", identity, NULL
	};

	setup_profile(
		"profile: myprofile\n"
		"ldap-authzid: dn:cn=profile,dc=example,dc=org\n"
		"\n"
	);
	run_parse(argv, 5, &result, ctrls);

	ASSERT(check_ldap_authzid(&result, ctrls, identity));

	cleanup_parse(&result, ctrls);
	teardown();
	return 1;
}


/*
 * run_arguments_tests
 */
void run_arguments_tests(void)
{
	printf("=== arguments.c test suite ===\n\n");

	printf("Group 1: --base without profiles\n");
	TEST(cli_base_no_profile);
	TEST(multiple_cli_bases_no_profile);
	TEST(no_base_anywhere);

	printf("\nGroup 2: --base from profile only\n");
	TEST(profile_base_no_cli);
	TEST(default_profile_base);

	printf("\nGroup 3: --base override (regression)\n");
	TEST(cli_base_overrides_profile);
	TEST(cli_base_overrides_multiple_profile_bases);
	TEST(multiple_cli_bases_override_profile);
	TEST(cli_base_overrides_default_profile);

	printf("\nGroup 4: argument string ownership\n");
	TEST(string_ownership);

	printf("\nGroup 5: LDAP proxied authorization\n");
	TEST(ldap_authzid_default);
	TEST(ldap_authzid_cli);
	TEST(ldap_authzid_profile);
	TEST(ldap_authzid_last_option_wins);
	TEST(ldap_authzid_cli_overrides_profile);
}
