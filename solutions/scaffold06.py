import angr
import claripy
import sys
import os
os.chdir(os.path.dirname(os.path.abspath(__file__)))

def main(argv):
    path_to_binary = '../challenges/06_angr_symbolic_dynamic_memory'
    project = angr.Project(path_to_binary)

    start_address = 0x080486B3
    initial_state = project.factory.blank_state(addr=start_address)

    # scanf("%8s %8s").
    # 和上一题不同，本题输入的变量在堆上，也就是说你不知道它的具体确定地址
    # 1. 那么就假定它的确定地址，首先要明确肯定知道这个引用这个变量的变量地址，如本题第一个是使用 buffer0 这个变量
    #  buffer0 = (char *)malloc(9u); scanf("%8s", buffer0); if (!strncmp(buffer0, "JYMLUKNI", 8u)) ..
    # 2. buffer0 变量的地址是知道的，所以就伪造 buffer0 指向一个虚假地址 fake_addr，然后 fake_addr 再和我们定义的 data 进行绑定。最后运行后得到 data 
    password_size_in_bits = 64
    password0 = claripy.BVS('password0', password_size_in_bits)
    password1 = claripy.BVS('password1', password_size_in_bits)

    # 直接使用虚假地址
    # Before: buffer0 --> malloc_addr --> data
    # Nownow: buffer0 --> fake_addr --> our_data
    # Note: by default, Angr stores integers in memory with big-endianness. 
    # To specify to use the endianness of your arch, use endness=project.arch.memory_endness. 
    # On x86, this is little-endian.
    fake_addr0 = 0xffffc93c 
    fake_addr1 = 0xffffc94c
    buffer0_addr = 0x09B810A8
    buffer1_addr = 0x09B810B0

    # address <--> data
    initial_state.memory.store(buffer0_addr, fake_addr0, endness=project.arch.memory_endness)
    initial_state.memory.store(buffer1_addr, fake_addr1, endness=project.arch.memory_endness)
    initial_state.memory.store(fake_addr0, password0)
    initial_state.memory.store(fake_addr1, password1)

    simulation = project.factory.simgr(initial_state)

    def is_successful(state):
        stdout_output = state.posix.dumps(sys.stdout.fileno())
        return (b'Good Job.' in stdout_output)

    def should_abort(state):
        stdout_output = state.posix.dumps(sys.stdout.fileno())
        return (b'Try again.' in stdout_output)

    simulation.explore(find=is_successful, avoid=should_abort)

    if simulation.found:
        solution_state = simulation.found[0]

        solution0 = solution_state.solver.eval(password0, cast_to=bytes)
        solution1 = solution_state.solver.eval(password1, cast_to=bytes)

        solution = solution0 + b" " + solution1

        print(solution)
    else:
        raise Exception('Could not find the solution')

if __name__ == '__main__':
    main(sys.argv)
