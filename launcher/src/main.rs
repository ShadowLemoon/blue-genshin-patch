#![allow(clippy::missing_transmute_annotations)]

use std::collections::HashSet;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use windows::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32First, Module32Next, Process32First, Process32Next, 
    MODULEENTRY32, PROCESSENTRY32, TH32CS_SNAPMODULE, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::LibraryLoader::{LoadLibraryExW, GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32};
use windows::Win32::System::Threading::CreateMutexA;
use windows::Win32::UI::WindowsAndMessaging::{SetWindowsHookExW, UnhookWindowsHookEx, HHOOK, WH_CBT};
use windows::core::PCWSTR;
use std::sync::LazyLock;

const DEFAULT_EXECUTABLES: &[&str] = &["GenshinImpact.exe", "YuanShen.exe"];
const DEFAULT_DLL_NAME: &str = "d3d11.dll";
const WAIT_TIMEOUT_SECONDS: u64 = 300; // 最多等待5分钟

// 全局静态变量用于跟踪已注入的进程
static INJECTED_PIDS: LazyLock<Mutex<HashSet<u32>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

fn main() -> ExitCode {
    // 解析命令行参数
    let args: Vec<String> = std::env::args().collect();

    let mut dll_name = DEFAULT_DLL_NAME.to_string();
    let mut target_executables: Vec<String> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--dll" => {
                if i + 1 < args.len() {
                    dll_name = args[i + 1].clone();
                    i += 2;
                } else {
                    eprintln!("错误: --dll 参数需要指定 DLL 文件名");
                    print_usage(&args[0]);
                    let _ = std::io::stdin().read_line(&mut String::new());
                    return ExitCode::FAILURE;
                }
            }
            "--exe" => {
                if i + 1 < args.len() {
                    target_executables.push(args[i + 1].clone());
                    i += 2;
                } else {
                    eprintln!("错误: --exe 参数需要指定进程名");
                    print_usage(&args[0]);
                    let _ = std::io::stdin().read_line(&mut String::new());
                    return ExitCode::FAILURE;
                }
            }
            "--help" | "-h" => {
                print_usage(&args[0]);
                return ExitCode::SUCCESS;
            }
            _ => {
                eprintln!("错误: 未知参数 '{}'", args[i]);
                print_usage(&args[0]);
                let _ = std::io::stdin().read_line(&mut String::new());
                return ExitCode::FAILURE;
            }
        }
    }

    // 如果没有指定目标进程,使用默认列表
    if target_executables.is_empty() {
        target_executables = DEFAULT_EXECUTABLES.iter().map(|s| s.to_string()).collect();
    }

    // 获取当前 exe 所在目录
    let exe_path = std::env::current_exe().unwrap();
    let exe_dir = exe_path.parent().unwrap();

    // DLL 路径为 exe 同级目录
    let dll_path = exe_dir.join(&dll_name);
    if !dll_path.is_file() {
        eprintln!("错误: 未找到 DLL 文件: {}", dll_path.display());
        eprintln!();
        print_usage(&args[0]);
        let _ = std::io::stdin().read_line(&mut String::new());
        return ExitCode::FAILURE;
    }

    println!("DLL 路径: {}", dll_path.display());

    // 转换为宽字符串
    let dll_path_wide: Vec<u16> = dll_path
        .to_str()
        .unwrap()
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    // 设置 Windows Hook 进行全局注入
    println!("正在设置 Windows Hook...");
    let (hook, mutex) = match hook_library(&dll_path_wide) {
        Ok(handles) => handles,
        Err(code) => {
            match code {
                100 => eprintln!("错误: 另一个 3DMigotoLoader 实例正在运行"),
                200 => eprintln!("错误: 无法加载 DLL 文件: {}", dll_path.display()),
                300 => eprintln!("错误: DLL 缺少必需的 CBTProc 入口点"),
                400 => eprintln!("错误: 无法设置 Windows Hook"),
                _ => eprintln!("错误: 未知错误代码 {}", code),
            }
            let _ = std::io::stdin().read_line(&mut String::new());
            return ExitCode::FAILURE;
        }
    };

    println!("✓ Windows Hook 设置成功");
    println!("监控进程创建事件...");
    println!("目标进程名:");
    for exe in &target_executables {
        println!("  - {}", exe);
    }

    // 等待注入完成
    let dll_path_str = dll_path.to_str().unwrap();
    let result = wait_for_injection(
        dll_path_str,
        &target_executables,
        WAIT_TIMEOUT_SECONDS as i32,
    );

    // 清理 Hook
    println!("正在清理 Windows Hook...");
    unsafe {
        if let Some(h) = hook {
            let _ = UnhookWindowsHookEx(h);
        }
        if let Some(m) = mutex {
            let _ = CloseHandle(m);
        }
    }

    match result {
        Ok(_) => {
            println!("✓ 注入完成，启动器退出");
            ExitCode::SUCCESS
        }
        Err(_) => {
            eprintln!("✗ 等待超时，未检测到游戏进程或注入失败");
            let _ = std::io::stdin().read_line(&mut String::new());
            ExitCode::FAILURE
        }
    }
}

/// 设置 Windows Hook 进行全局 DLL 注入
fn hook_library(dll_path: &[u16]) -> Result<(Option<HHOOK>, Option<HANDLE>), i32> {
    unsafe {
        // 创建互斥锁防止多个实例运行
        let mutex_name = windows::core::s!("Local\\3DMigotoLoader");
        let mutex = CreateMutexA(None, false, mutex_name).map_err(|_| 100)?;
        
        if GetLastError().0 == 183 { // ERROR_ALREADY_EXISTS
            return Err(100);
        }

        // 加载 DLL
        let module = LoadLibraryExW(
            PCWSTR(dll_path.as_ptr()),
            None,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
        .map_err(|_| 200)?;

        // 获取 CBTProc 函数地址
        let cbt_proc = GetProcAddress(module, windows::core::s!("CBTProc"));
        if cbt_proc.is_none() {
            // 如果没有 CBTProc,不需要 FreeLibrary,因为 Hook 需要模块保持加载
            return Err(300);
        }

        // 设置 Windows Hook
        let hook = SetWindowsHookExW(
            WH_CBT,
            Some(std::mem::transmute(cbt_proc.unwrap())),
            Some(module.into()),
            0,
        )
        .map_err(|_| 400)?;

        Ok((Some(hook), Some(mutex)))
    }
}

/// 等待目标进程并验证注入
fn wait_for_injection(
    dll_path: &str,
    target_executables: &[String],
    timeout_seconds: i32,
) -> Result<(), ()> {
    let dll_path_wide: Vec<u16> = dll_path
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    for _seconds in 0..timeout_seconds {
        if check_for_running_target(target_executables, &dll_path_wide) {
            return Ok(());
        }
        thread::sleep(Duration::from_secs(1));
    }
    Err(())
}

/// 检查目标进程是否运行并验证注入
fn check_for_running_target(target_executables: &[String], dll_path: &[u16]) -> bool {
    unsafe {
        let snapshot = match CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
            Ok(s) => s,
            Err(_) => {
                println!("检查失败: 无效句柄: {:?}", GetLastError());
                return false;
            }
        };

        let mut entry = PROCESSENTRY32 {
            dwSize: std::mem::size_of::<PROCESSENTRY32>() as u32,
            ..Default::default()
        };

        let mut found = false;

        if Process32First(snapshot, &mut entry).is_ok() {
            loop {
                let exe_name = String::from_utf8_lossy(
                    &entry
                        .szExeFile
                        .iter()
                        .take_while(|&&c| c != 0)
                        .map(|&c| c as u8)
                        .collect::<Vec<u8>>(),
                )
                .to_string();

                // 检查是否是目标进程
                if target_executables.iter().any(|target| target == &exe_name) {
                    if verify_injection(&entry, dll_path) {
                        found = true;
                    }
                }

                if Process32Next(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }

        let _ = CloseHandle(snapshot);
        found
    }
}

/// 验证 DLL 是否已注入到目标进程
fn verify_injection(pe: &PROCESSENTRY32, dll_path: &[u16]) -> bool {
    unsafe {
        // 获取 DLL 的基本文件名
        let dll_basename = get_basename_from_wide(dll_path);

        // 创建模块快照
        let snapshot = loop {
            match CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pe.th32ProcessID) {
                Ok(s) => break s,
                Err(e) if e.code().0 == 0x8007012bu32 as i32 => continue, // ERROR_BAD_LENGTH, 重试
                Err(_) => {
                    return false;
                }
            }
        };

        let mut me = MODULEENTRY32 {
            dwSize: std::mem::size_of::<MODULEENTRY32>() as u32,
            ..Default::default()
        };

        if Module32First(snapshot, &mut me).is_err() {
            let _ = CloseHandle(snapshot);
            return false;
        }

        // 第一个模块是可执行文件本身
        let exe_name = String::from_utf8_lossy(
            &me.szExePath
                .iter()
                .take_while(|&&c| c != 0)
                .map(|&c| c as u8)
                .collect::<Vec<u8>>(),
        ).to_string();

        let mut pids = INJECTED_PIDS.lock().unwrap();
        let is_new_process = !pids.contains(&pe.th32ProcessID);

        if is_new_process {
            println!("发现目标进程 ({}): {}", pe.th32ProcessID, exe_name);
        }

        let mut found = false;

        // 遍历所有已加载的模块
        while Module32Next(snapshot, &mut me).is_ok() {
            let module_name = String::from_utf8_lossy(
                &me.szModule
                    .iter()
                    .take_while(|&&c| c != 0)
                    .map(|&c| c as u8)
                    .collect::<Vec<u8>>(),
            ).to_string();

            // 检查模块名是否匹配
            if module_name.eq_ignore_ascii_case(&dll_basename) {
                let module_path = String::from_utf8_lossy(
                    &me.szExePath
                        .iter()
                        .take_while(|&&c| c != 0)
                        .map(|&c| c as u8)
                        .collect::<Vec<u8>>(),
                ).to_string();

                let dll_path_str = String::from_utf16_lossy(dll_path);

                if module_path.eq_ignore_ascii_case(&dll_path_str.trim_end_matches('\0')) {
                    if is_new_process {
                        println!("{}: 3DMigoto 已加载 :)", pe.th32ProcessID);
                        pids.insert(pe.th32ProcessID);
                    }
                    found = true;
                } else {
                    // 检查是否有重复的 DLL
                    let exe_dir = get_directory_from_path(&exe_name);
                    let mod_dir = get_directory_from_path(&module_path);

                    if exe_dir.eq_ignore_ascii_case(&mod_dir) {
                        println!(
                            "\n\n\n警告: 在游戏目录中发现第二个 3DMigoto 副本:\n{}\n这可能导致崩溃 - 请删除游戏目录中的副本后重试\n\n\n",
                            module_path
                        );
                    }
                }
            }
        }

        let _ = CloseHandle(snapshot);
        found
    }
}

/// 从宽字符路径中获取文件名
fn get_basename_from_wide(path: &[u16]) -> String {
    let path_str = String::from_utf16_lossy(path);
    let path_str = path_str.trim_end_matches('\0');
    
    if let Some(pos) = path_str.rfind('\\') {
        path_str[pos + 1..].to_string()
    } else {
        path_str.to_string()
    }
}

/// 从路径中获取目录部分
fn get_directory_from_path(path: &str) -> String {
    if let Some(pos) = path.rfind('\\') {
        path[..pos + 1].to_string()
    } else {
        String::new()
    }
}

/// 进程创建监控 (保留作为备用方案,但主要使用 Hook 方式)
#[allow(dead_code)]
fn monitor_process_creation(
    _target_executables: Arc<Vec<String>>,
    _dll_path: Arc<String>,
    _injected: Arc<Mutex<bool>>,
) {
    // 此函数已被 Windows Hook 方式替代,保留作为参考
    println!("注意: 当前使用 Windows Hook 方式进行注入,轮询监控已禁用");
}

#[allow(dead_code)]
fn print_usage(program_name: &str) {
    eprintln!("用法: {} [选项]", program_name);
    eprintln!();
    eprintln!("选项:");
    eprintln!("  --dll <文件名>    指定要注入的 DLL 文件名 (默认: {})", DEFAULT_DLL_NAME);
    eprintln!("  --exe <进程名>    指定目标进程名 (可多次使用)");
    eprintln!("  --help, -h        显示此帮助信息");
    eprintln!();
    eprintln!("默认目标进程: {:?}", DEFAULT_EXECUTABLES);
    eprintln!();
    eprintln!("示例:");
    eprintln!("  {}                                    # 使用默认配置", program_name);
    eprintln!("  {} --dll yuzuha.dll                    # 指定 DLL", program_name);
    eprintln!("  {} --exe Game.exe                      # 指定单个目标进程", program_name);
    eprintln!("  {} --exe \"My Game.exe\"                # 带空格的进程名", program_name);
    eprintln!("  {} --dll custom.dll --exe Game1.exe --exe Game2.exe", program_name);
    eprintln!("                                            # 指定 DLL 和多个目标进程");
}

/// 查找目标进程,返回 (PID, 进程名) - 已废弃,使用 check_for_running_target 替代
#[allow(dead_code)]
fn find_target_process(target_executables: &[String]) -> Option<(u32, String)> {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;

        let mut entry = PROCESSENTRY32 {
            dwSize: std::mem::size_of::<PROCESSENTRY32>() as u32,
            ..Default::default()
        };

        if Process32First(snapshot, &mut entry).is_ok() {
            loop {
                // 获取进程名
                let exe_name = String::from_utf8_lossy(
                    &entry.szExeFile
                        .iter()
                        .take_while(|&&c| c != 0)
                        .map(|&c| c as u8)
                        .collect::<Vec<u8>>(),
                )
                .to_string();

                // 检查是否是目标进程
                if target_executables.iter().any(|target| target == &exe_name) {
                    let pid = entry.th32ProcessID;
                    let _ = CloseHandle(snapshot);
                    return Some((pid, exe_name));
                }

                if Process32Next(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }

        let _ = CloseHandle(snapshot);
        None
    }
}

/// 获取所有匹配的目标进程 - 已废弃,使用 check_for_running_target 替代
#[allow(dead_code)]
fn get_all_target_processes(target_executables: &[String]) -> Option<Vec<(u32, String)>> {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;

        let mut entry = PROCESSENTRY32 {
            dwSize: std::mem::size_of::<PROCESSENTRY32>() as u32,
            ..Default::default()
        };

        let mut results = Vec::new();

        if Process32First(snapshot, &mut entry).is_ok() {
            loop {
                let exe_name = String::from_utf8_lossy(
                    &entry.szExeFile
                        .iter()
                        .take_while(|&&c| c != 0)
                        .map(|&c| c as u8)
                        .collect::<Vec<u8>>(),
                )
                .to_string();

                if target_executables.iter().any(|target| target == &exe_name) {
                    results.push((entry.th32ProcessID, exe_name));
                }

                if Process32Next(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }

        let _ = CloseHandle(snapshot);

        if results.is_empty() {
            None
        } else {
            Some(results)
        }
    }
}

/// 标准远程线程注入方式 - 已废弃,使用 Windows Hook 方式替代
#[allow(dead_code)]
fn inject_standard(_h_target: HANDLE, _dll_path: &str) -> bool {
    // 此函数已被 Windows Hook 方式替代
    false
}
