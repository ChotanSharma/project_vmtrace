#include <string>
#include <cstdlib>
#include <iostream>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/errno.h>
#include <linux/ptrace.h>
#include <sys/user.h>
#include <deque>
#include <algorithm>
#include <iomanip>
#include <vector>


// FIFO page replacement algorithm
bool fifo(unsigned long long page_num,
          std::deque<unsigned long long>& frames,
          int max_pages) {

    // Check whether the page is already in memory
    if (std::find(frames.begin(), frames.end(), page_num)
        != frames.end()) {
        return false;  // Page hit
    }

    // If memory is full, remove the oldest page
    if (frames.size() >= static_cast<size_t>(max_pages)) {
        frames.pop_front();
    }

    // Load the new page into memory
    frames.push_back(page_num);

    return true;  // Page fault
}

// LRU page replacement algorithm
bool lru(unsigned long long page_num,
         std::deque<unsigned long long>& frames,
         int max_pages) {

    // Search for the requested page
    auto it = std::find(frames.begin(),
                        frames.end(), page_num);

    // If the page is already in memory
    if (it != frames.end()) {

        // Remove it from its current position
        frames.erase(it);

        // Move it to the most recently used position
        frames.push_back(page_num);

        return false;  // Page hit
    }

    // If memory is full, remove the least recently used page
    if (frames.size() >= static_cast<size_t>(max_pages)) {
        frames.pop_front();
    }

    // Load the new page
    frames.push_back(page_num);

    return true;  // Page fault
}

// Frame structure for Clock algorithm
struct ClockFrame {
    unsigned long long page;
    bool reference_bit;
};

// Clock (Second Chance) page replacement algorithm
bool clock_replace(
    unsigned long long page_num,
    std::vector<ClockFrame>& frames,
    int max_pages,
    size_t& clock_hand) {

    // Check whether the page is already in memory
    for (auto& frame : frames) {
        if (frame.page == page_num) {
            frame.reference_bit = true;
            return false;  // Page hit
        }
    }

    // If memory has available space
    if (frames.size() < static_cast<size_t>(max_pages)) {
        frames.push_back({page_num, true});
        return true;  // Page fault
    }

    // Search for a page to replace
    while (true) {

        if (frames[clock_hand].reference_bit) {

            // Give the page a second chance
            frames[clock_hand].reference_bit = false;

            // Move to the next frame
            clock_hand = (clock_hand + 1) % frames.size();

        } else {

            // Replace the page
            frames[clock_hand].page = page_num;
            frames[clock_hand].reference_bit = true;

            // Advance the clock hand
            clock_hand = (clock_hand + 1) % frames.size();

            return true;  // Page fault
        }
    }
}

// Frame structure for LFU algorithm
struct LFUFrame {
    unsigned long long page;
    unsigned long long frequency;
};

// LFU page replacement algorithm
bool lfu(unsigned long long page_num,
         std::vector<LFUFrame>& frames,
         int max_pages) {

    // Check whether the page is already in memory
    for (auto& frame : frames) {
        if (frame.page == page_num) {

            // Increase the access frequency
            frame.frequency++;

            return false;  // Page hit
        }
    }

    // If memory has available space
    if (frames.size() < static_cast<size_t>(max_pages)) {
        frames.push_back({page_num, 1});

        return true;  // Page fault
    }

    // Find the least frequently used page
    size_t victim = 0;

    for (size_t i = 1; i < frames.size(); i++) {
        if (frames[i].frequency <
            frames[victim].frequency) {

            victim = i;
        }
    }

    // Remove the least frequently used page
    frames.erase(frames.begin() + victim);

    // Load the new page with frequency 1
    frames.push_back({page_num, 1});

    return true;  // Page fault
}
int main(int argc, char* argv[]) {
    // Default simulation options
    std::string policy = "fifo";
    int max_pages = 10;
    bool verbose = false;
    bool quiet = false;

    int i = 1;

    // Parse vmtrace command-line options
    while (i < argc) {
        std::string arg = argv[i];

        if (arg == "-p") {
            if (i + 1 >= argc) {
                std::cerr << "Missing replacement policy\n";
                return 1;
            }

            policy = argv[i + 1];

            if (policy != "fifo" &&
                policy != "lru" &&
                policy != "clock" &&
                policy != "lfu") {
                std::cerr << "Invalid replacement policy\n";
                return 1;
            }

            i += 2;
        }
        else if (arg == "-n") {
            if (i + 1 >= argc) {
                std::cerr << "Missing page allocation\n";
                return 1;
            }

            char* end;
            long value = std::strtol(argv[i + 1], &end, 10);

            if (*end != '\0' || value <= 0 ||
                value > 2147483647L) {
                std::cerr << "Invalid page allocation\n";
                return 1;
            }

            max_pages = static_cast<int>(value);
            i += 2;
        }
        else if (arg == "-v") {
            verbose = true;
            i++;
        }
        else if (arg == "-q") {
            quiet = true;
            i++;
        }
        else if (arg == "--") {
            i++;
            break;
        }
        else if (arg[0] == '-') {
            std::cerr << "Unknown option: " << arg << "\n";
            return 1;
        }
        else {
            // Beginning of the target program
            break;
        }
    }

    // Make sure a target program was provided
    if (i >= argc) {
        std::cerr << "Usage: ./vmtrace [options] program [args]\n";
        return 1;
    }

    pid_t ch_pid = fork();
    if (ch_pid == 0) {
        // Tell parent to trace this process
        ptrace(static_cast<__ptrace_request>(PTRACE_TRACEME), getpid(), nullptr, nullptr);
        raise(SIGSTOP); // stop myself so the parent can start tracing
        execvp(argv[i], &argv[i]);
	// handle unsuccessful execution	
	perror("execvp");
	_exit(1);
    } else {
        struct user_regs_struct regs;
        int status;

	// obtain the sys page size
	long page_size = sysconf(_SC_PAGESIZE);
		
	// FIFO page storage
	std::deque<unsigned long long> fifo_frames;

	// LRU page storage
	std::deque<unsigned long long> lru_frames;

	// Clock page storage
	std::vector<ClockFrame> clock_frames;

	// LFU frame
	std::vector<LFUFrame> lfu_frames;

	// Clock hand starts at the first frame
	size_t clock_hand = 0;

	// Simulation counters
	unsigned long long ref_count = 0;
	unsigned long long page_faults = 0;

	// Track the previously referenced page
	unsigned long long previous_page = 0;
	bool first_reference = true;
        
	// Wait for the child's initial SIGSTOP
        waitpid(ch_pid, &status, 0);

        // Notify the parent when exec succeeds
        ptrace((__ptrace_request) PTRACE_SETOPTIONS,
               ch_pid, nullptr, PTRACE_O_EXITKILL);

        // Continue until the target program is loaded
        ptrace((__ptrace_request) PTRACE_CONT,
               ch_pid, nullptr, nullptr);

        while (true) {
            // Wait for the child to stop
            pid_t who = waitpid(ch_pid, &status, 0);

            if (who == -1)
                break;

            // Check whether the child has terminated
            if (WIFEXITED(status) || WIFSIGNALED(status))
                break;

            if (WIFSTOPPED(status)) {
                // Retrieve CPU registers
                if (ptrace((__ptrace_request) PTRACE_GETREGS,
                           ch_pid, nullptr, &regs) == -1) {
                    perror("PTRACE_GETREGS");
                    break;
                }

                // Extract the virtual memory address
		unsigned long long mem_addr = regs.rip;

		// Calculate the virtual page number
		unsigned long long page_num = mem_addr / page_size;

		// Count every memory reference
		ref_count++;

		// Apply the selected replacement policy
		if (policy == "fifo") {
    			if (fifo(page_num, fifo_frames, max_pages)) {
       				 page_faults++;
    			}
		}
		else if (policy == "lru") {
   		        if (lru(page_num, lru_frames, max_pages)) {
        			page_faults++;
    			}
		}
		else if (policy == "clock") {
 			if (clock_replace(page_num, clock_frames,
                      		max_pages, clock_hand)) {
        			page_faults++;
   			 }
		}
		else if (policy == "lfu") {
    			if (lfu(page_num, lfu_frames, max_pages)) {
        			page_faults++;
    			}
		}

		// Print the memory address and page number
		// Determine whether the memory reference
		// has shifted to a different page
		bool page_changed = first_reference ||
                    (page_num != previous_page);

		// Control output based on the selected mode
		if (!quiet) {

    			if (page_changed) {
        			// Display address and page number
        			std::cout << std::dec
                  		<< "[" << ref_count << "/" << page_faults << "]"
                  		<< " At: " << std::hex << mem_addr
                  		<< " Page: " << page_num
                 	        << std::endl;
    			}
    			else if (verbose) {
        		// Display every instruction address in verbose mode
        		std::cout << std::dec
        		        << "[" << ref_count << "/" << page_faults << "]"
                  		<< " At: " << std::hex << mem_addr
                  		<< std::endl;
    }
}

// Update the previously referenced page
previous_page = page_num;
first_reference = false;
                // Execute the next instruction
                if (ptrace((__ptrace_request) PTRACE_SINGLESTEP,
                           ch_pid, nullptr, nullptr) == -1) {
                    perror("PTRACE_SINGLESTEP");
                    break;
                }
            }
        }

        // Calculate the page fault percentage
	double fault_rate = 0.0;

	if (ref_count > 0) {
    		fault_rate = 100.0 * page_faults / ref_count;
	}

	// Print simulation summary
	std::cout << std::dec
        	<< "\nPage Allocation: " << max_pages
         	<< ", RefCount: " << ref_count
          	<< ", Page Faults: " << page_faults
          	<< " (" << std::fixed << std::setprecision(4)
          	<< fault_rate << "%)"
          	<< std::endl;
    }
    return 0;
}

