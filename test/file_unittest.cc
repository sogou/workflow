/*
  File IO tests: pread/pwrite, preadv/pwritev, fsync and concurrent
  path-based file tasks.
*/

#include <gtest/gtest.h>
#include <stdio.h>
#include <string.h>
#include <fcntl.h>
#include <vector>
#include <string>
#include <atomic>
#ifndef _WIN32
#include <unistd.h>
#include <sys/uio.h>
#endif
#include "workflow/WFTaskFactory.h"
#include "workflow/WFFacilities.h"

#ifdef _WIN32
#define WF_TEST_OPEN_FLAGS	(O_RDWR | O_CREAT | O_TRUNC | O_BINARY)
#define WF_TEST_RDONLY_FLAGS	(O_RDONLY | O_BINARY)
#else
#define WF_TEST_OPEN_FLAGS	(O_RDWR | O_CREAT | O_TRUNC)
#define WF_TEST_RDONLY_FLAGS	(O_RDONLY)
#endif

static void fill_pattern(std::vector<unsigned char>& buf, size_t seed)
{
	for (size_t i = 0; i < buf.size(); i++)
		buf[i] = (unsigned char)((i * 31 + seed) % 251);
}

static long wait_file_io(WFFileIOTask *task, int *state, int *error)
{
	WFFacilities::WaitGroup wg(1);
	long retval = -1;

	*state = WFT_STATE_UNDEFINED;
	*error = -1;
	task->set_callback([&](WFFileIOTask *t) {
		*state = t->get_state();
		*error = t->get_error();
		retval = t->get_retval();
		wg.done();
	});
	task->start();
	wg.wait();
	return retval;
}

static long wait_file_vio(WFFileVIOTask *task, int *state, int *error)
{
	WFFacilities::WaitGroup wg(1);
	long retval = -1;

	*state = WFT_STATE_UNDEFINED;
	*error = -1;
	task->set_callback([&](WFFileVIOTask *t) {
		*state = t->get_state();
		*error = t->get_error();
		retval = t->get_retval();
		wg.done();
	});
	task->start();
	wg.wait();
	return retval;
}

static long wait_file_sync(WFFileSyncTask *task, int *state, int *error)
{
	WFFacilities::WaitGroup wg(1);
	long retval = -1;

	*state = WFT_STATE_UNDEFINED;
	*error = -1;
	task->set_callback([&](WFFileSyncTask *t) {
		*state = t->get_state();
		*error = t->get_error();
		retval = t->get_retval();
		wg.done();
	});
	task->start();
	wg.wait();
	return retval;
}

TEST(file_unittest, pwrite_pread)
{
	const char *path = "file_unittest_basic.tmp";
	const size_t size = 256 * 1024;
	const size_t patch_off = 12345;
	const size_t patch_len = 777;
	std::vector<unsigned char> data(size), out(size), patch(patch_len);
	int state, error;
	long ret;
	int fd;

	remove(path);
	fd = open(path, WF_TEST_OPEN_FLAGS, 0644);
	ASSERT_GE(fd, 0);

	fill_pattern(data, 1);
	ret = wait_file_io(WFTaskFactory::create_pwrite_task(fd, data.data(),
						 size, 0, nullptr), &state, &error);
	EXPECT_EQ(state, WFT_STATE_SUCCESS);
	EXPECT_EQ(error, 0);
	EXPECT_EQ(ret, (long)size);

	ret = wait_file_io(WFTaskFactory::create_pread_task(fd, out.data(),
						 size, 0, nullptr), &state, &error);
	EXPECT_EQ(state, WFT_STATE_SUCCESS);
	EXPECT_EQ(ret, (long)size);
	EXPECT_EQ(memcmp(out.data(), data.data(), size), 0);

	fill_pattern(patch, 7);
	memcpy(data.data() + patch_off, patch.data(), patch_len);
	ret = wait_file_io(WFTaskFactory::create_pwrite_task(fd, patch.data(),
						 patch_len, (off_t)patch_off, nullptr),
					   &state, &error);
	EXPECT_EQ(state, WFT_STATE_SUCCESS);
	EXPECT_EQ(ret, (long)patch_len);

	memset(out.data(), 0, size);
	ret = wait_file_io(WFTaskFactory::create_pread_task(fd, out.data(),
						 size, 0, nullptr), &state, &error);
	EXPECT_EQ(state, WFT_STATE_SUCCESS);
	EXPECT_EQ(ret, (long)size);
	EXPECT_EQ(memcmp(out.data(), data.data(), size), 0);

	/* Read at EOF returns 0 bytes. */
	memset(out.data(), 0, 64);
	ret = wait_file_io(WFTaskFactory::create_pread_task(fd, out.data(),
						 64, (off_t)size, nullptr), &state, &error);
	EXPECT_EQ(state, WFT_STATE_SUCCESS);
	EXPECT_EQ(ret, 0);

	/* Negative offset fails with EINVAL. */
	ret = wait_file_io(WFTaskFactory::create_pread_task(fd, out.data(),
						 64, -1, nullptr), &state, &error);
	EXPECT_EQ(state, WFT_STATE_SYS_ERROR);
	EXPECT_EQ(error, EINVAL);

	/* fsync and fdatasync succeed. */
	ret = wait_file_sync(WFTaskFactory::create_fsync_task(fd, nullptr),
						 &state, &error);
	EXPECT_EQ(state, WFT_STATE_SUCCESS);
	ret = wait_file_sync(WFTaskFactory::create_fdatasync_task(fd, nullptr),
						 &state, &error);
	EXPECT_EQ(state, WFT_STATE_SUCCESS);

	close(fd);
	remove(path);
}

static void test_vio_fd(void)
{
	const char *path = "file_unittest_vio_fd.tmp";
	const size_t sizes[3] = { 100, 200, 300 };
	const size_t total = 600;
	const size_t offset = 50;
	std::vector<unsigned char> src[3], dst[3];
	struct iovec iov_w[3], iov_r[3], iov_part;
	int state, error;
	long ret;
	int fd;

	remove(path);
	fd = open(path, WF_TEST_OPEN_FLAGS, 0644);
	ASSERT_GE(fd, 0);

	for (int i = 0; i < 3; i++)
	{
		src[i].resize(sizes[i]);
		dst[i].resize(sizes[i]);
		fill_pattern(src[i], (size_t)(i + 3));
		iov_w[i].iov_base = src[i].data();
		iov_w[i].iov_len = sizes[i];
		iov_r[i].iov_base = dst[i].data();
		iov_r[i].iov_len = sizes[i];
	}

	ret = wait_file_vio(WFTaskFactory::create_pwritev_task(fd, iov_w, 3,
						 (off_t)offset, nullptr), &state, &error);
	EXPECT_EQ(state, WFT_STATE_SUCCESS);
	EXPECT_EQ(ret, (long)total);

	ret = wait_file_vio(WFTaskFactory::create_preadv_task(fd, iov_r, 3,
						 (off_t)offset, nullptr), &state, &error);
	EXPECT_EQ(state, WFT_STATE_SUCCESS);
	EXPECT_EQ(ret, (long)total);
	for (int i = 0; i < 3; i++)
		EXPECT_EQ(memcmp(src[i].data(), dst[i].data(), sizes[i]), 0);

	/* Partial read crossing EOF. */
	unsigned char tail[64];
	memset(tail, 0, sizeof tail);
	iov_part.iov_base = tail;
	iov_part.iov_len = sizeof tail;
	ret = wait_file_vio(WFTaskFactory::create_preadv_task(fd, &iov_part, 1,
						 (off_t)(offset + total - 50), nullptr),
						&state, &error);
	EXPECT_EQ(state, WFT_STATE_SUCCESS);
	EXPECT_EQ(ret, 50);
	EXPECT_EQ(memcmp(tail, src[2].data() + sizes[2] - 50, 50), 0);

	close(fd);
	remove(path);
}

TEST(file_unittest, preadv_pwritev)
{
	test_vio_fd();
}

TEST(file_unittest, path_preadv_pwritev)
{
	const char *path = "file_unittest_vio_path.tmp";
	const size_t sizes[3] = { 64, 128, 256 };
	std::vector<unsigned char> src[3], dst[3];
	struct iovec iov_w[3], iov_r[3];
	int state, error;
	long ret;

	remove(path);
	for (int i = 0; i < 3; i++)
	{
		src[i].resize(sizes[i]);
		dst[i].resize(sizes[i]);
		fill_pattern(src[i], (size_t)(i + 11));
		iov_w[i].iov_base = src[i].data();
		iov_w[i].iov_len = sizes[i];
		iov_r[i].iov_base = dst[i].data();
		iov_r[i].iov_len = sizes[i];
	}

	ret = wait_file_vio(WFTaskFactory::create_pwritev_task(path, iov_w, 3,
						 16, nullptr), &state, &error);
	EXPECT_EQ(state, WFT_STATE_SUCCESS);
	EXPECT_EQ(ret, 448L);

	ret = wait_file_vio(WFTaskFactory::create_preadv_task(path, iov_r, 3,
						 16, nullptr), &state, &error);
	EXPECT_EQ(state, WFT_STATE_SUCCESS);
	EXPECT_EQ(ret, 448L);
	for (int i = 0; i < 3; i++)
		EXPECT_EQ(memcmp(src[i].data(), dst[i].data(), sizes[i]), 0);

	remove(path);
}

struct ConcurrentCtx
{
	std::vector<unsigned char> buf;
	size_t offset;
};

TEST(file_unittest, concurrent_path_tasks)
{
	const char *path = "file_unittest_concurrent.tmp";
	const int n = 64;
	const size_t block = 4096;
	const size_t total = (size_t)n * block;
	std::vector<unsigned char> init(total), final(total);
	std::vector<ConcurrentCtx> ctxs(n);
	std::atomic<int> bad(0);
	int state, error;
	long ret;
	int fd;

	remove(path);
	fill_pattern(init, 5);
	ret = wait_file_io(WFTaskFactory::create_pwrite_task(path, init.data(),
						 total, 0, nullptr), &state, &error);
	ASSERT_EQ(state, WFT_STATE_SUCCESS);
	ASSERT_EQ(ret, (long)total);

	/* Concurrent path preads: every task opens its own fd. */
	{
		WFFacilities::WaitGroup wg(n);

		for (int i = 0; i < n; i++)
		{
			ctxs[i].buf.resize(block);
			ctxs[i].offset = (size_t)i * block;
			auto *task = WFTaskFactory::create_pread_task(path,
					ctxs[i].buf.data(), block, (off_t)ctxs[i].offset,
					[&, i](WFFileIOTask *t) {
						if (t->get_state() != WFT_STATE_SUCCESS ||
							t->get_retval() != (long)block)
						{
							bad++;
						}
						else if (memcmp(ctxs[i].buf.data(),
										init.data() + ctxs[i].offset,
										block) != 0)
						{
							bad++;
						}

						wg.done();
					});
			task->start();
		}

		wg.wait();
	}

	EXPECT_EQ(bad.load(), 0);

	/* Concurrent path pwrites into distinct blocks. */
	{
		WFFacilities::WaitGroup wg(n);

		for (int i = 0; i < n; i++)
		{
			fill_pattern(ctxs[i].buf, (size_t)(i + 21));
			auto *task = WFTaskFactory::create_pwrite_task(path,
					ctxs[i].buf.data(), block, (off_t)ctxs[i].offset,
					[&, i](WFFileIOTask *t) {
						if (t->get_state() != WFT_STATE_SUCCESS ||
							t->get_retval() != (long)block)
							bad++;

						wg.done();
					});
			task->start();
		}

		wg.wait();
	}

	EXPECT_EQ(bad.load(), 0);

	fd = open(path, WF_TEST_RDONLY_FLAGS);
	ASSERT_GE(fd, 0);
	ret = wait_file_io(WFTaskFactory::create_pread_task(fd, final.data(),
						 total, 0, nullptr), &state, &error);
	EXPECT_EQ(state, WFT_STATE_SUCCESS);
	EXPECT_EQ(ret, (long)total);
	for (int i = 0; i < n; i++)
	{
		std::vector<unsigned char> expect(block);

		fill_pattern(expect, (size_t)(i + 21));
		EXPECT_EQ(memcmp(final.data() + (size_t)i * block,
						 expect.data(), block), 0);
	}

	close(fd);
	remove(path);
}
