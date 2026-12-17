// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.27;

import {BaseScript} from "./Base.s.sol";
import {Create2} from "@openzeppelin/contracts/utils/Create2.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";
import {OpenAccountFactory} from "../src/OpenAccountFactory.sol";
import {ERC7579ECDSAValidator} from "../src/modules/validators/ERC7579ECDSAValidator.sol";
import {ERC7579P256Validator} from "../src/modules/validators/ERC7579P256Validator.sol";
import {ERC7579WebAuthnValidator} from "../src/modules/validators/ERC7579WebAuthnValidator.sol";
import {ERC7579MultisigValidator} from "../src/modules/validators/ERC7579MultisigValidator.sol";
import {ERC7579MultisigWeightedValidator} from "../src/modules/validators/ERC7579MultisigWeightedValidator.sol";
import {ERC7579ERC20Spender} from "../src/modules/executors/ERC7579ERC20Spender.sol";
import {ERC7579NativeSpender} from "../src/modules/executors/ERC7579NativeSpender.sol";
import {ERC7579SocialRecoveryExecutor} from "../src/modules/executors/ERC7579SocialRecoveryExecutor.sol";

contract DeployScript is BaseScript {
    using Strings for *;

    // See https://github.com/Arachnid/deterministic-deployment-proxy
    // According to this research: https://ethereum-magicians.org/t/eip-7997-deterministic-factory-predeploy/24998/15
    // the Arachnid deployment proxy is the widest proxy available and its adoption suggests that a
    // more effect approach to support deterministic addresses is to enshrine it as a predeployed contract
    // through proposals like [RIP-7740](https://github.com/ethereum/RIPs/blob/master/RIPS/rip-7740.md).
    address public constant DEPLOYMENT_PROXY = 0x4e59b44847b379578588920cA78FbF26c0B4956C;

    function run() public broadcast {
        // Factory
        _deployOpenAccountFactory();

        // Modules
        _deployERC7579ECDSAValidator();
        _deployERC7579P256Validator();
        _deployERC7579WebAuthnValidator();
        _deployERC7579MultisigValidator();
        _deployERC7579MultisigWeightedValidator();
        _deployERC7579ERC20Spender();
        _deployERC7579NativeSpender();
        _deployERC7579SocialRecoveryExecutor();
    }

    function _deployOpenAccountFactory() internal {
        address deployedAddress = _deploy("OpenAccountFactory", type(OpenAccountFactory).creationCode);
        vm.writeJson(
            vm.serializeAddress("address", "OpenAccountFactory", deployedAddress),
            "packages/contracts/deployments.json",
            string.concat("$.", block.chainid.toString())
        );
        vm.writeJson(
            vm.serializeAddress(
                "address",
                "OpenAccountImplementation",
                OpenAccountFactory(deployedAddress).implementation()
            ),
            "packages/contracts/deployments.json",
            string.concat("$.", block.chainid.toString())
        );
    }

    function _deployERC7579ECDSAValidator() internal {
        address deployedAddress = _deploy("ERC7579ECDSAValidator", type(ERC7579ECDSAValidator).creationCode);
        vm.writeJson(
            vm.serializeAddress("address", "ERC7579ECDSAValidator", deployedAddress),
            "packages/contracts/deployments.json",
            string.concat("$.", block.chainid.toString())
        );
    }

    function _deployERC7579P256Validator() internal {
        address deployedAddress = _deploy("ERC7579P256Validator", type(ERC7579P256Validator).creationCode);
        vm.writeJson(
            vm.serializeAddress("address", "ERC7579P256Validator", deployedAddress),
            "packages/contracts/deployments.json",
            string.concat("$.", block.chainid.toString())
        );
    }

    function _deployERC7579WebAuthnValidator() internal {
        address deployedAddress = _deploy("ERC7579WebAuthnValidator", type(ERC7579WebAuthnValidator).creationCode);
        vm.writeJson(
            vm.serializeAddress("address", "ERC7579WebAuthnValidator", deployedAddress),
            "packages/contracts/deployments.json",
            string.concat("$.", block.chainid.toString())
        );
    }

    function _deployERC7579MultisigValidator() internal {
        address deployedAddress = _deploy("ERC7579MultisigValidator", type(ERC7579MultisigValidator).creationCode);
        vm.writeJson(
            vm.serializeAddress("address", "ERC7579MultisigValidator", deployedAddress),
            "packages/contracts/deployments.json",
            string.concat("$.", block.chainid.toString())
        );
    }

    function _deployERC7579MultisigWeightedValidator() internal {
        address deployedAddress = _deploy(
            "ERC7579MultisigWeightedValidator",
            type(ERC7579MultisigWeightedValidator).creationCode
        );
        vm.writeJson(
            vm.serializeAddress("address", "ERC7579MultisigWeightedValidator", deployedAddress),
            "packages/contracts/deployments.json",
            string.concat("$.", block.chainid.toString())
        );
    }

    function _deployERC7579ERC20Spender() internal {
        address deployedAddress = _deploy("ERC7579ERC20Spender", type(ERC7579ERC20Spender).creationCode);
        vm.writeJson(
            vm.serializeAddress("address", "ERC7579ERC20Spender", deployedAddress),
            "packages/contracts/deployments.json",
            string.concat("$.", block.chainid.toString())
        );
    }

    function _deployERC7579NativeSpender() internal {
        address deployedAddress = _deploy("ERC7579NativeSpender", type(ERC7579NativeSpender).creationCode);
        vm.writeJson(
            vm.serializeAddress("address", "ERC7579NativeSpender", deployedAddress),
            "packages/contracts/deployments.json",
            string.concat("$.", block.chainid.toString())
        );
    }

    function _deployERC7579SocialRecoveryExecutor() internal {
        address deployedAddress = _deploy(
            "ERC7579SocialRecoveryExecutor",
            type(ERC7579SocialRecoveryExecutor).creationCode
        );
        vm.writeJson(
            vm.serializeAddress("address", "ERC7579SocialRecoveryExecutor", deployedAddress),
            "packages/contracts/deployments.json",
            string.concat("$.", block.chainid.toString())
        );
    }

    function _deploy(string memory key, bytes memory creationCode) internal returns (address) {
        bytes32 salt = bytes32(0);
        address predictedAddress = Create2.computeAddress(salt, keccak256(creationCode), DEPLOYMENT_PROXY);
        if (predictedAddress.code.length == 0) {
            require(DEPLOYMENT_PROXY.code.length > 0, "Deployment proxy not available on this chain");
            (bool success) = LowLevelCall.callNoReturn(DEPLOYMENT_PROXY, abi.encodePacked(salt, creationCode));
            require(success && predictedAddress.code.length > 0, string.concat("Failed to deploy ", key));
        }
        return predictedAddress;
    }
}
