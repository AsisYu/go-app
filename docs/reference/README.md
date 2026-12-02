# 参考资产说明

本目录保存**目标服务端**的逆向参考材料，用于理解第三方协议行为，不是本项目的接口定义。

- `openapi.json` 是从目标服务端逆向得到的参考接口清单（66 个路径），仅用于对照与调研。
- 它**不得**用于代码生成，也**不得**接入契约 diff CI；否则会把第三方接口误当成本项目契约。
- 本项目唯一的服务端契约是 `api/openapi.yaml`（手写来源，经 `oapi-codegen` / `openapi-typescript` 生成并使用）。

本目录其他文件（`nk_client.py`、`lease_sample.json`、`extract_exe.py`、`unpack_pyz.py`、`wine_setup.md`）同属逆向与工具链参考资料，不进入产品实现或构建流程。
