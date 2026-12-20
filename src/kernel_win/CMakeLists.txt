cmake_minimum_required(VERSION 3.10)
project(kernel_win)

set(SRC
	mpoller.c
	poller.c
	rbtree.c
	msgqueue.c
	thrdpool.c
	CommRequest.cc
	CommScheduler.cc
	Communicator.cc
	Executor.cc
	SubTask.cc
	IOService_win.cc
	pthread_sync.c
)

add_library(${PROJECT_NAME} OBJECT ${SRC})

target_include_directories(${PROJECT_NAME} PRIVATE ${WF_KERNEL_HEADER_DIR}/win_include)
