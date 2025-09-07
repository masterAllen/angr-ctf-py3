import angr
import sys
import os
os.chdir(os.path.dirname(os.path.abspath(__file__)))

def main(argv):
    # Create an Angr project.
    path_to_binary = '../challenges/00_angr_find'  # :string
    project = angr.Project(path_to_binary)

    # Tell Angr where to start executing (should it start from the main() or somewhere else?) 
    # For now, use the entry_state function to instruct Angr to start from main().
    initial_state = project.factory.entry_state()

    # Create a simulation manager initialized with the starting state. 
    # It provides a number of useful tools to search and execute the bip.nary.
    simulation = project.factory.simgr(initial_state)

    # find: 待分析的地址
    # 0x8048698: put("Good Job")
    print_good_address = 0x8048698 
    simulation.explore(find=print_good_address)

    if simulation.found:
        solution_state = simulation.found[0]

        # Print the string that Angr wrote to stdin to follow solution_state.
        print(solution_state.posix.dumps(sys.stdin.fileno()))
    else:
        raise Exception('Could not find the solution')

if __name__ == '__main__':
    main(sys.argv)
