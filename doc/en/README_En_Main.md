# English documentation of WinTypeLibrary _(WTL)_
## **Content**
- [Describtion](#describtion-wintypelibrary-_wtl_)
  - [Main Features](#main-features) 
  - [Project Status](#project-status)
  - [Requirements](#requirements)
  - [Documentation](#documentation)
  - [License](#license)
- [Project Tree](#project-tree)
- [Docomentation of modules](#modules-documentation)
- [This library on PyPi](#pypi)








## Describtion WinTypeLibrary **_WTL_**
**WinTypeLibrary (WTL)** is a Python library designed to provide a convenient interface for working with Windows system functionality through the Windows API.

The library aims to simplify common Windows operations by providing reusable Python functions for retrieving system information, managing processes, working with the Windows Registry, and interacting with other system components.

WTL is designed to make Windows-specific functionality easier to use while preserving the flexibility of the underlying Windows API.

### Main Features

- **System Information** — retrieve information about the Windows operating system and system architecture.
- **Process Management** — obtain process information and perform supported process-related operations.
- **Windows Registry** — access and manage registry keys and values.
- **Memory Operations** — inspect and interact with process memory through Windows API functions.
- **Windows Hooks** — provide functionality for working with Windows hooks.
- **Privilege Elevation** — request elevated privileges when required by an operation.

### Project Status

WinTypeLibrary is currently under active development. Some modules are stable, while others are still in beta and have not yet been fully tested.

Please check the module documentation and release notes before using individual features.

### Requirements

- Windows operating system
- Python 3.
- Appropriate permissions for operations that require elevated privileges.

### Documentation

Documentation is available in English and Russian. Each module has a separate document describing its purpose, functions, parameters, and usage.

### License

WinTypeLibrary is distributed under the MIT License. See the [`LICENSE`](../../LICENSE) file for details.







## Project Tree

- WinType_Repository
  - [doc](../../doc)
    - [en](../../doc/en)
      - [README_En_Main.md](../../doc/en/README_En_Main.md) <- here is en doc _you are alredy here_
      - [README_En_Elevate.md](../../doc/en/README_En_Elevate.md)
      - [README_En_Hooks.md](../../doc/en/README_En_Hooks.md)
      - [README_En_WinInfo.md](../../doc/en/README_En_WinInfo.md)
      - [README_En_WinMemory.md](../../doc/en/README_En_WinMemory.md)
      - [README_En_WinProces.md](../../doc/en/README_En_WinProcess.md)
      - [README_En_WinRegistry.md](../../doc/en/README_En_WinRegistry.md)
    - [ru](../../doc/ru)
      - [README_Ru_Main.md](../../doc/ru/README_Ru_Main.md) <- here is ru doc
      - [README_Ru_Elevate.md](../../doc/ru/README_Ru_Elevate.md)
      - [README_Ru_Hooks.md](../../doc/ru/README_Ru_Hooks.md)
      - [README_Ru_WinInfo.md](../../doc/ru/README_Ru_WinInfo.md)
      - [README_Ru_WinMemory.md](../../doc/ru/README_Ru_WinMemory.md)
      - [README_Ru_WinProcess.md](../../doc/ru/README_Ru_WinProcess.md)
      - [README_Ru_WinRegistry.md](../../doc/ru/README_Ru_WinRegistry.md)
  - [beta](../../src/beta) <- here is beta package **#NON-TESTED**
  - [src](../../src) <- main project's folder
    - [dev](../../src/dev) <- develop folder
      - [WinTypeLibrary_DEV](../../src/dev/WinTypeLibrary_DEV) <-DON'D DOWNLOAD THIS PACKAGE it's non beta
    - [releases](../../src/releases)
      - [v-1.0.1 x64](../../src/releases/v-1.0.1%20x64)
        - [.whl](../../src/releases/v-1.0.1%20x64/.whl) <- ready-made lib for pip install
        - [raw](../../src/releases/v-1.0.1%20x64/raw) <- raw version without .whl _only .py files_
    - [beta](../../src/beta) <- packages in testing
      - now nothing here
  - [LICENSE](../../LICENSE) <- MIT license
## Modules documentation

- [Elevate.py](README_En_Elevate.md)
- [Hooks.py](README_En_Hooks.md)
- [WinInfo.py](README_En_WinInfo.md)
- [WinMemory.py](README_En_WinMemory.md)
- [WinProces.py](README_En_WinProcess.md)
- [WinRegistry.py](README_En_WinRegistry.md)

### PyPi

**_Currentry, there are no releases of this library on PyPi_**

