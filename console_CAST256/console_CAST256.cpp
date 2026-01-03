#include <boost/program_options.hpp>

#include <filesystem>
#include <fstream>
#include "CAST256.h"

#define DEFAULT_OUT_LOC "./output.txt"
#define CONFIG_FILE_LOC "./cast256_conf.cfg"

//--enc=false -i ..\console_CAST256\output.txt -o "crypto.txt" --key="ABCDABCDABCDABCD"
//--enc=true -i ..\console_CAST256\in.txt -o "output.txt" --key="ABCDABCDABCDABCD"

using string = std::string;
using bs_string = std::basic_string<uint8_t>;
namespace opt = boost::program_options;
namespace fs = std::filesystem;

std::vector<string> Split16Chars(string str) noexcept
{
    std::vector<string> ret_vec;
    const unsigned int split_size = 16;

    if (str.size() == 0)
    {
        return ret_vec;
    }

    if (str.size() % split_size != 0)
    {
        str.resize(str.size() + (split_size - str.size() % split_size), ' ');
    }

    for (int i = 0; i < str.size(); i += split_size)
    {
        ret_vec.push_back(str.substr(i, split_size));
    }

    return ret_vec;
}

void Process(const std::string& input_path, const std::string& key, const std::string& output_path, const bool encrypt, const bool cbc)
{
    fs::path in_path(input_path);
    
    if (!fs::exists(in_path))
    {
        throw std::exception("input file does not exist");
    }

    if (fs::is_directory(fs::path(input_path)))
    {
        throw std::exception("input path is a directory");
    }

    std::ifstream input(input_path);
    if (!input.is_open())
    {
        throw std::exception("Input file is unavailable");
    }

    std::string content;
    for (char ch = 0; input.get(ch); )
    {
        content += ch;
    }

    input.close();
    
    auto vec = Split16Chars(content);

    //////////////ENCRYPT/DECRYPT//////////////
    Cast256Context context;
    bs_string bs_key(key.begin(), key.end());
    cast256Init(&context, bs_key);

    bs_string bs_output;
    bs_output.resize(16);

    bs_string bs_output_context;
    bs_string outer;

    bs_string iv;
	iv.resize(16, 0);

    if (cbc && encrypt)
    {
        for (auto& el : iv)
        {
            el = rand() % 26 + 97;//English
        }
        std::ofstream IVfile("iv.txt");
        
        for (auto& el : iv)
        {
            IVfile << el;
        }
    }
    else if (cbc && !encrypt)
    {
        std::ifstream IVfile("iv.txt");
        iv.clear();
        for (char ch = 0; IVfile.get(ch); )
        {
            iv += static_cast<uint8_t>(ch);
        }
		IVfile.close();
    }

    for (auto& el : vec)
    {
        bs_string bs_input(el.begin(), el.end());

        if (!cbc)
        {
            outer = (encrypt) ? (ecb_encrypt(&context, bs_input, bs_output.data())) : (ecb_decrypt(&context, bs_input, bs_output.data()));
        }
        else
        {
            outer = (encrypt) ? (cbc_encrypt(&context, bs_input, iv.data())) : (cbc_decrypt(&context, bs_input, iv.data()));
        }

        bs_output_context.append(outer);
    }
    //////////////////////////////////////////

    std::ofstream output(output_path);

    if (!output.is_open())
    {
        throw std::exception("Output file is unavailable");
    }

    for (const auto el : bs_output_context)
    {
        output << ((encrypt) ? static_cast<const char>(el) : static_cast<char>(el));
    }

    output.close();
}

int main(int argc, char* argv[])
{
    opt::options_description desc("General options");
    desc.add_options()
        ("key,k", opt::value<std::string>()->required(), "Encrypt Key")
        ("input,i", opt::value<std::string>()->required(), "Input file location")
        ("output,o", opt::value<std::string>()->default_value(DEFAULT_OUT_LOC), "Output file location")
        ("config,c", opt::value<std::string>()->default_value(CONFIG_FILE_LOC), "Configuration file location")
        ("enc,e", opt::value<bool>()->default_value(true), "Unset encrypt key, if need to decrypt")
        //("ebc", opt::value<bool>()->default_value(false), "Set flag, if ebc mode needed")
        ("cbc", opt::value<bool>()->default_value(false), "Set flag, if cbc mode needed")
        ("help,h", "Produce help message");
    opt::variables_map vm;

    //opt::store(opt::parse_command_line(argc, argv, desc), vm);
    opt::store(opt::command_line_parser(argc, argv).options(desc).allow_unregistered().run(), vm);

    if (vm.count("help"))
    {
        std::cout << desc << std::endl;
        return 0;
    }

    try
    {
        opt::store(opt::parse_config_file<char>(vm["config"].as<std::string>().c_str(), desc), vm);
    }
    catch (...)
    {
        try
        {
            opt::store(opt::parse_config_file<char>(CONFIG_FILE_LOC, desc), vm);
        }
        catch (const opt::reading_file& ex)
        {
            std::cout << ex.what() << std::endl;
        }
    }
    
    try
    {
        opt::notify(vm);
    }
    catch (const opt::required_option& ex)
    {
        std::cout << "Critical error: " << ex.what() << std::endl;
        return 1;
    }
    catch (...)
    {
        std::cout << "Undefined syntax excepted" << std::endl;
        return 1;
    }

    try
    {
        Process(vm["input"].as<std::string>(), vm["key"].as<std::string>(), vm["output"].as<std::string>(), vm["enc"].as<bool>(), vm["cbc"].as<bool>());
    }
    catch (const std::exception& ex)
    {
        std::cout << "Critical error: " << ex.what() << std::endl;
    }
    catch (...)
    {
        std::cout << "RETURNED EXIT CODE 1" << std::endl;
    }
}