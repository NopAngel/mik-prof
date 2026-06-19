#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <stdarg.h> 
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <sys/reg.h>

#define MAX_SYSCALLS 500
#define MAX_PIDS 128

typedef struct {
    pid_t pid;
    int is_entry;
    struct timespec start_time[MAX_SYSCALLS];
} ProcessTrack;

ProcessTrack tracked_pids[MAX_PIDS];
int tracked_pid_count = 0;

unsigned long syscall_counts[MAX_SYSCALLS] = {0};
unsigned long total_traps = 0;


extern void printz(char* arg, char* fmt, ...);

ProcessTrack* 
get_proc_track(pid_t pid) 
{
    for (int i = 0; i < tracked_pid_count; i++) {
        if (tracked_pids[i].pid == pid) return &tracked_pids[i];
    }
    if (tracked_pid_count < MAX_PIDS) {
        tracked_pids[tracked_pid_count].pid = pid;
        tracked_pids[tracked_pid_count].is_entry = 1; 
        memset(tracked_pids[tracked_pid_count].start_time, 0, sizeof(struct timespec) * MAX_SYSCALLS);
        return &tracked_pids[tracked_pid_count++];
    }
    return NULL;
}

void 
read_child_mem(pid_t pid, unsigned long long addr, char *buffer, size_t len) 
{
    size_t i = 0;
    while (i < len - 1) {
        long word = ptrace(PTRACE_PEEKDATA, pid, addr + i, NULL);
        if (word == -1) break;
        char *ptr = (char *)&word;
        for (int j = 0; j < 8 && i < len - 1; j++) {
            buffer[i] = ptr[j];
            if (buffer[i] == '\0') return; 
            i++;
        }
    }
    buffer[i] = '\0';
}

int 
main(int argc, char *argv[]) 
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <target_program> [args...]\n", argv[0]);
        return 1;
    }


    pid_t root_pid = fork();
    if (root_pid < 0) return 1;

    if (root_pid == 0) {
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        raise(SIGSTOP);
        execvp(argv[1], &argv[1]);
        _exit(1);
    }

    int status;
    pid_t active_pid = waitpid(-1, &status, 0); 
    if (active_pid < 0) return 1;

    ptrace(PTRACE_SETOPTIONS, root_pid, NULL, 
           PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEFORK | PTRACE_O_TRACECLONE | PTRACE_O_TRACEVFORK);

    get_proc_track(root_pid);

    while (tracked_pid_count > 0) {
        if (ptrace(PTRACE_SYSCALL, active_pid, NULL, NULL) < 0) {
            for(int i = 0; i < tracked_pid_count; i++) {
                if(tracked_pids[i].pid == active_pid) {
                    tracked_pids[i] = tracked_pids[--tracked_pid_count];
                    break;
                }
            }
            active_pid = waitpid(-1, &status, 0);
            continue;
        }

        active_pid = waitpid(-1, &status, 0);
        if (active_pid < 0) break;

        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            for (int i = 0; i < tracked_pid_count; i++) {
                if (tracked_pids[i].pid == active_pid) {
                    tracked_pids[i] = tracked_pids[--tracked_pid_count];
                    break;
                }
            }
            continue;
        }

        if (WIFSTOPPED(status) && (status >> 16 == PTRACE_EVENT_FORK || status >> 16 == PTRACE_EVENT_CLONE)) {
            unsigned long new_child_pid;
            ptrace(PTRACE_GETEVENTMSG, active_pid, NULL, &new_child_pid);
            get_proc_track((pid_t)new_child_pid); 
            
            printz("FORESTRY", "Spawned grandchild process linked up   -> PID: %lu\n", new_child_pid);
            continue;
        }

        if (WIFSTOPPED(status) && (WSTOPSIG(status) == (SIGTRAP | 0x80))) {
            ProcessTrack *proc = get_proc_track(active_pid);
            if (!proc) continue;

            struct user_regs_struct regs;
            if (ptrace(PTRACE_GETREGS, active_pid, NULL, &regs) == 0) {
                unsigned long long syscall_id = regs.orig_rax;

                if (syscall_id < MAX_SYSCALLS) {
                    if (proc->is_entry) {
                        if (syscall_id == 257) { // sys_openat
                            char filepath[128];
                            read_child_mem(active_pid, regs.rsi, filepath, sizeof(filepath));

                            if (strstr(filepath, "locale") != NULL) {
                                printz("FIREWALL", "PID %d tried to read: %s            *BLOCKED*  \n", active_pid, filepath);
                            
                                regs.orig_rax = -1; 
                                ptrace(PTRACE_SETREGS, active_pid, NULL, &regs);
                            }
                        }

                        if (syscall_id == 1) { // sys_write
                            int target_fd = regs.rdi;
                            if (target_fd == 1 || target_fd == 2) {
                                char payload[64];
                                size_t bytes_to_sniff = (regs.rdx > 63) ? 63 : regs.rdx;
                                read_child_mem(active_pid, regs.rsi, payload, bytes_to_sniff);
                                
                                printz("SNIFFER", "PID %d writing to FD %d: \"%.*s\"\n", active_pid, target_fd, (int)bytes_to_sniff, payload);
                            }
                        }

                        clock_gettime(CLOCK_MONOTONIC, &proc->start_time[syscall_id]);
                    } else {
                        syscall_counts[syscall_id]++;
                        total_traps++;
                    }
                    proc->is_entry = !proc->is_entry; 
                }
            }
        }
    }

    printz("SUMMARY", "Total aggregated system operations trapped: %lu\n", total_traps);
    return 0;
}