# vim: tabstop=4 shiftwidth=4 softtabstop=4

# Copyright 2024 Lenovo
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Manage tasks, loops, and background

import asyncio
import inspect
import random

tsks = {}

class TaskHolder:
    def __init__(self, coro, args):
        self._coro = coro
        self._args = args
        self._cancelled = False
        self._task = None
        self._assigned = asyncio.Event()
    
    def cancel(self):
        self._cancelled = True
        if self._task:
            self._task.cancel()
    
    def cancelled(self):
        return self._cancelled
    
    async def run(self):
        return await self._coro(*self._args)
    
    def assign_task(self, task):
        self._task = task
        self._assigned.set()

    async def wait(self):
        # a holder queued by a full pool has no task yet
        while self._task is None:
            await self._assigned.wait()
        return await self._task
    
class TaskPile:
    def __init__(self, pool):
        self.pool = pool
        self._tasks = {}
        self._taskholders = set()
    
    def spawn(self, coro_func, *args):
        task = self.pool.schedule(coro_func, *args)
        self._taskholders.add(task)
        self._tasks[spawn_task(task.wait())] = task
        return task
    
    def __aiter__(self):
        return self

    async def __anext__(self):
        if not self._tasks:
            raise StopAsyncIteration
        done, _ = await asyncio.wait(self._tasks.keys(), return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            taskhlder = self._tasks[task]
            self._taskholders.discard(taskhlder)
            self._tasks.pop(task, None)
            return task.result()

class TaskPool:
    def __init__(self, max_concurrent=128):
        self.max_concurrent = max_concurrent
        self._tasks = set()
        self._pending = []

    
    def _done_callback(self, task):
        self._tasks.discard(task)
        while self._pending and len(self._tasks) < self.max_concurrent:
            tholder = self._pending.pop(0)
            if tholder.cancelled():
                continue
            currtask = spawn_task(tholder.run())
            tholder.assign_task(currtask)
            self._tasks.add(currtask)
            currtask.add_done_callback(self._done_callback)


    def schedule(self, coro_func, *args):
        tholder = TaskHolder(coro_func, args)
        if len(self._tasks) >= self.max_concurrent:
            self._pending.append(tholder)
            return tholder
        currtask = spawn_task(tholder.run())
        tholder.assign_task(currtask)
        self._tasks.add(currtask)
        currtask.add_done_callback(self._done_callback)
        return tholder
    
    def running(self):
        return bool(self._tasks)
    
    async def waitall(self):
        while self._tasks or self._pending:
            if self._tasks:
                done, _ = await asyncio.wait(self._tasks, return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    self._tasks.discard(task)

tasksitter = None
logtrace = None

async def task_starmap(coro, iterable, max_concurrent=256):
    semaphore = asyncio.Semaphore(max_concurrent)

    async def sem_coro(*args):
        async with semaphore:
            return await coro(*args)

    tasks = [asyncio.create_task(sem_coro(*item)) for item in iterable]
    for task in asyncio.as_completed(tasks):
        yield await task

async def task_imap(coro, iterable, max_concurrent=256):
    semaphore = asyncio.Semaphore(max_concurrent)

    async def sem_coro(item):
        async with semaphore:
            return await coro(item)

    tasks = [asyncio.create_task(sem_coro(item)) for item in iterable]
    for task in asyncio.as_completed(tasks):
        yield await task

async def _sit_tasks():
    while True:
        while not tsks:
            await asyncio.sleep(15)
        tsk_list = [tsks[x] for x in tsks]
        cmpl, pnding = await asyncio.wait(tsk_list, return_when=asyncio.FIRST_COMPLETED, timeout=15)
        for tskid in list(tsks):
            if tsks[tskid].done():
                try:
                    tsk = tsks[tskid]
                    del tsks[tskid]
                    if not tsk.cancelled():
                        await tsk
                except Exception as e:
                    if logtrace:
                        logtrace()
                    else:
                        print(repr(e))


def spawn_task(coro):
    try:
        return asyncio.create_task(coro)
    except AttributeError:
        return asyncio.get_running_loop().create_task(coro)


def spawn(coro):
    global tasksitter
    if not tasksitter:
        tasksitter = spawn_task(_sit_tasks())
    tskid = random.random()
    while tskid in tsks:
        tskid = random.random()
    tsks[tskid] = spawn_task(coro)
    return tsks[tskid]


async def _sleep_and_run(sleeptime, func, args):
    await asyncio.sleep(sleeptime)
    ret = func(*args)
    if inspect.isawaitable(ret):
        await ret


def spawn_after(sleeptime, func, *args):
    if func is None:
        raise Exception('tf')
    return spawn(_sleep_and_run(sleeptime, func, args))


def spawn_task_after(sleeptime, func, *args):
    if func is None:
        raise Exception('tf')
    return spawn_task(_sleep_and_run(sleeptime, func, args))

