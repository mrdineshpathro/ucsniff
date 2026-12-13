#include "SkinWorker.h"

static int themeColor;

SkinWorker::SkinWorker()
{

	//themeColor = 0;

}
SkinWorker::~SkinWorker()
{


}
void SkinWorker::setBackground(Graphics& g)
{
	switch(themeColor)
	{

		case 1:
			// sipera1
	                g.fillAll (Colours::white);
			g.setGradientFill (ColourGradient (Colour (0xffcde420),
                                       (float) (proportionOfWidth (0.2881f)), (float) (proportionOfHeight (0.3675f)),
                                       Colour (0xff131b2b),
                                       (float) (proportionOfWidth (0.6091f)), (float) (proportionOfHeight (0.7351f)),
                                       false));
			g.fillRect (proportionOfWidth (0.0000f), proportionOfHeight (0.0000f), proportionOfWidth (1.0000f), proportionOfHeight (1.0000f));
			break;

		case 2:
			// sipera2
			g.fillAll (Colours::white);
			g.setGradientFill (ColourGradient (Colour (0xff4b699d),
                                       (float) (proportionOfWidth (0.3210f)), (float) (proportionOfHeight (0.1225f)),
                                       Colour (0xff131b2b),
                                       (float) (proportionOfWidth (0.5432f)), (float) (proportionOfHeight (0.4900f)),
                                       false));
			g.fillRect (proportionOfWidth (0.0000f), proportionOfHeight (0.0000f), proportionOfWidth (1.0000f), proportionOfHeight (1.0000f));
			break;
		case 3:
			// sipera3
			g.fillAll (Colours::white);
			g.setGradientFill (ColourGradient (Colour (0xfff6f6f6),
                                       (float) (proportionOfWidth (0.9300f)), (float) (proportionOfHeight (0.3430f)),
                                       Colour (0xff131b2b),
                                       (float) (proportionOfWidth (0.9794f)), (float) (proportionOfHeight (0.3430f)),
                                       false));
			g.fillRect (proportionOfWidth (0.1523f), proportionOfHeight (0.0000f), proportionOfWidth (0.8518f), proportionOfHeight (1.0000f));
			g.setGradientFill (ColourGradient (Colour (0xff131b2b),
                                       (float) (proportionOfWidth (0.0247f)), (float) (proportionOfHeight (0.4655f)),
                                       Colour (0xff4b699d),
                                       (float) (proportionOfWidth (0.0988f)), (float) (proportionOfHeight (0.4655f)),
                                       false));
			g.fillRect (proportionOfWidth (0.0000f), proportionOfHeight (0.0000f), proportionOfWidth (0.1317f), proportionOfHeight (1.0000f));
			g.setColour (Colour (0xfff6f6f6));
			g.fillRect (proportionOfWidth (0.0905f), proportionOfHeight (0.0000f), proportionOfWidth (0.0658f), proportionOfHeight (1.0000f));
			g.setColour (Colour (0xffcde420));
			g.fillRect (proportionOfWidth (0.1070f), proportionOfHeight (0.0000f), proportionOfWidth (0.0082f), proportionOfHeight (1.0000f));
			break;
		case 4:
			// sipera4
			g.fillAll (Colours::white);
			g.setGradientFill (ColourGradient (Colour (0xffcde420),
                                       (float) (proportionOfWidth (0.1646f)), (float) (proportionOfHeight (0.1838f)),
                                       Colour (0xff4b699d),
                                       (float) (proportionOfWidth (0.4527f)), (float) (proportionOfHeight (0.3430f)),
                                       true));
			g.fillRect (proportionOfWidth (0.0000f), proportionOfHeight (0.0000f), proportionOfWidth (1.0000f), proportionOfHeight (1.0000f));
			break;
		case 5:
			// sipera5
			g.fillAll (Colours::white);
			g.setGradientFill (ColourGradient (Colour (0xff131b2b),
                                       (float) (proportionOfWidth (0.0823f)), (float) (proportionOfHeight (0.5145f)),
                                       Colour (0xff4b699d),
                                       (float) (proportionOfWidth (0.3045f)), (float) (proportionOfHeight (0.5145f)),
                                       false));
			g.fillRect (proportionOfWidth (0.0000f), proportionOfHeight (0.0000f), proportionOfWidth (0.5000f), proportionOfHeight (1.0000f));
			g.setGradientFill (ColourGradient (Colour (0xffcde420),
                                       (float) (proportionOfWidth (0.9136f)), (float) (proportionOfHeight (0.5268f)),
                                       Colour (0xff4b699d),
                                       (float) (proportionOfWidth (0.6996f)), (float) (proportionOfHeight (0.5391f)),
                                       false));
			g.fillRect (proportionOfWidth (0.5000f), proportionOfHeight (0.0000f), proportionOfWidth (0.5000f), proportionOfHeight (1.0000f));
			break;
		case 6:
			// viper1
			g.fillAll (Colours::white);
			g.setGradientFill (ColourGradient (Colour (0xff003f5f),
                                       (float) (proportionOfWidth (0.3704f)), (float) (proportionOfHeight (0.4655f)),
                                       Colour (0xff9c9e97),
                                       (float) (proportionOfWidth (0.6008f)), (float) (proportionOfHeight (0.4655f)),
                                       false));
			g.fillRect (proportionOfWidth (0.0000f), proportionOfHeight (0.0000f), proportionOfWidth (1.0000f), proportionOfHeight (1.0000f));
			break;
		case 7:
			// viper2
			/*g.fillAll (Colours::white);
			g.setGradientFill (ColourGradient (Colour (0xff003f5f),
                                       (float) (proportionOfWidth (0.0988f)), (float) (proportionOfHeight (0.7718f)),
                                       Colour (0xff9c9e97),
                                       (float) (proportionOfWidth (0.3457f)), (float) (proportionOfHeight (0.8576f)),
                                       true));
			g.fillRect (proportionOfWidth (0.0000f), proportionOfHeight (0.0000f), proportionOfWidth (0.5000f), proportionOfHeight (1.0000f));
			g.setGradientFill (ColourGradient (Colour (0xff9c9e97),
                                       (float) (proportionOfWidth (0.6091f)), (float) (proportionOfHeight (0.1225f)),
                                       Colour (0xff4e89a7),
                                       (float) (proportionOfWidth (0.6667f)), (float) (proportionOfHeight (0.2450f)),
                                       true));
			g.fillRect (proportionOfWidth (0.5000f), proportionOfHeight (0.0000f), proportionOfWidth (0.5000f), proportionOfHeight (1.0000f));*/

	                               g.setGradientFill (ColourGradient (Colour (0xffe4e8ee),
                                       432.0f, 448.0f,
                                       Colour (0xff131b2b),
                                       728.0f, 384.0f,
                                       false));
               g.fillRect (0, 0, proportionOfWidth (1.0000f), proportionOfHeight (1.0000f));

			break;
		case 8:
			// viper3 
			g.fillAll (Colour (0xff003f5f));
			g.setGradientFill (ColourGradient (Colour (0xff9c9e97),
                                       (float) (proportionOfWidth (0.1975f)), (float) (proportionOfHeight (0.5268f)),
                                       Colour (0xff4e89a7),
                                       (float) (proportionOfWidth (0.4198f)), (float) (proportionOfHeight (0.5268f)),
                                       false));
			g.fillRect (proportionOfWidth (0.0000f), proportionOfHeight (0.0000f), proportionOfWidth (1.0000f), proportionOfHeight (1.0000f));
			break;
		case 9:
			//viper4
			g.fillAll (Colours::white);
        g.setGradientFill (ColourGradient (Colours::aliceblue,
                                       (float) (proportionOfWidth (0.4280f)), (float) (proportionOfHeight (0.2687f)),
                        //               Colour (0xff183290),
					Colour (0xff131b2b),
                                       (float) (proportionOfWidth (0.3704f)), (float) (proportionOfHeight (0.4397f)),
                                       true));
        g.fillRect (proportionOfWidth (0.0000f), proportionOfHeight (0.0000f), proportionOfWidth (1.0000f), proportionOfHeight (0.5000f));
        g.setGradientFill (ColourGradient (Colours::aliceblue,
                                       (float) (proportionOfWidth (0.2222f)), (float) (proportionOfHeight (0.8672f)),
                                       //Colour (0xff183290),
					Colour (0xff131b2b),
                                       (float) (proportionOfWidth (0.1646f)), (float) (proportionOfHeight (0.7328f)),
                                       true));
        g.fillRect (proportionOfWidth (0.0000f), proportionOfHeight (0.5000f), proportionOfWidth (0.5000f), proportionOfHeight (0.5000f));

        g.setGradientFill (ColourGradient (Colours::azure,
                                       (float) (proportionOfWidth (0.9053f)), (float) (proportionOfHeight (0.8916f)),
                                       //Colour (0xff183290),
					Colour (0xff131b2b),
                                       (float) (proportionOfWidth (0.8395f)), (float) (proportionOfHeight (0.8061f)),
                                       true));
        g.fillRect (proportionOfWidth (0.5000f), proportionOfHeight (0.5000f), proportionOfWidth (0.5000f), proportionOfHeight (0.5000f));

			break;
		case 10:
			// viper5
			g.fillAll (Colours::white);
			g.setGradientFill (ColourGradient (Colour (0xff003f5f),
                                       (float) (proportionOfWidth (0.5267f)), (float) (proportionOfHeight (0.1960f)),
                                       Colour (0xff4e89a7),
                                       (float) (proportionOfWidth (0.5267f)), (float) (proportionOfHeight (0.3553f)),
                                       false));
			g.fillRect (proportionOfWidth (0.0000f), proportionOfHeight (0.0000f), proportionOfWidth (1.0000f), proportionOfHeight (0.5000f));
			g.setGradientFill (ColourGradient (Colour (0xff4e89a7),
                                       (float) (proportionOfWidth (0.5103f)), (float) (proportionOfHeight (0.7596f)),
                                       Colour (0xff9c9e97),
                                       (float) (proportionOfWidth (0.5103f)), (float) (proportionOfHeight (0.8576f)),
                                       false));
			g.fillRect (proportionOfWidth (0.0000f), proportionOfHeight (0.5000f), proportionOfWidth (1.0000f), proportionOfHeight (0.5000f));
			break;
		case 11:
			// lava1
	                g.fillAll (Colours::white);
			g.setGradientFill (ColourGradient (Colours::red,
                                       (float) (proportionOfWidth (0.0988f)), (float) (proportionOfHeight (0.1103f)),
                                       Colour (0xff030303),
                                       (float) (proportionOfWidth (0.1728f)), (float) (proportionOfHeight (0.2573f)),
                                       true)); 
			g.fillRect (proportionOfWidth (0.0000f), proportionOfHeight (0.0000f), proportionOfWidth (0.5000f), proportionOfHeight (1.0000f));
			g.setGradientFill (ColourGradient (Colours::red,
                                       (float) (proportionOfWidth (0.8807f)), (float) (proportionOfHeight (0.7718f)),
                                       Colour (0xff030303),
                                       (float) (proportionOfWidth (0.9218f)), (float) (proportionOfHeight (0.6003f)),
                                       true));
			g.fillRect (proportionOfWidth (0.5000f), proportionOfHeight (0.0000f), proportionOfWidth (0.5000f), proportionOfHeight (1.0000f));
			break;
		case 12:
			// lava2
			g.fillAll (Colours::white);
			g.setGradientFill (ColourGradient (Colours::red,
                                       (float) (proportionOfWidth (0.3621f)), (float) (proportionOfHeight (0.3430f)),
                                       Colour (0xff040404),
                                       (float) (proportionOfWidth (0.8230f)), (float) (proportionOfHeight (0.5513f)),
                                       false));
			g.fillRect (proportionOfWidth (0.0000f), proportionOfHeight (0.0000f), proportionOfWidth (1.0000f), proportionOfHeight (1.0000f));
			break;
		case 13:
			// lava3
			g.fillAll (Colours::white);
			g.setGradientFill (ColourGradient (Colours::red,
                                       (float) (proportionOfWidth (0.1235f)), (float) (proportionOfHeight (0.1715f)),
                                       Colour (0xff040404),
                                       (float) (proportionOfWidth (0.1564f)), (float) (proportionOfHeight (0.1593f)),
                                       false));
			g.fillRect (proportionOfWidth (0.0000f), proportionOfHeight (0.0000f), proportionOfWidth (0.5000f), proportionOfHeight (1.0000f));
			g.setGradientFill (ColourGradient (Colours::red,
                                       (float) (proportionOfWidth (0.9630f)), (float) (proportionOfHeight (0.3063f)),
                                       Colour (0xff040404),
                                       (float) (proportionOfWidth (0.8066f)), (float) (proportionOfHeight (0.3185f)),
                                       false));
			g.fillRect (proportionOfWidth (0.5000f), proportionOfHeight (0.0000f), proportionOfWidth (0.5000f), proportionOfHeight (1.0000f));
			break;
		case 14:
			// lava4
			g.fillAll (Colours::white);
			g.setGradientFill (ColourGradient (Colours::red,
                                       (float) (proportionOfWidth (0.0905f)), (float) (proportionOfHeight (0.5145f)),
                                       Colour (0xff030303),
                                       (float) (proportionOfWidth (0.1564f)), (float) (proportionOfHeight (0.5145f)),
                                       false));
			g.fillRect (proportionOfWidth (0.0000f), proportionOfHeight (0.0000f), proportionOfWidth (0.5000f), proportionOfHeight (1.0000f));
			g.setGradientFill (ColourGradient (Colour (0xff9c9e97),
                                       (float) (proportionOfWidth (1.0123f)), (float) (proportionOfHeight (0.4410f)),
                                       Colour (0xff030303),
                                       (float) (proportionOfWidth (0.8477f)), (float) (proportionOfHeight (0.4533f)),
                                       false));
			g.fillRect (proportionOfWidth (0.5000f), proportionOfHeight (0.0000f), proportionOfWidth (0.5000f), proportionOfHeight (1.0000f));
			break;
		case 15:
			// lava5
			g.fillAll (Colours::white);
			g.setGradientFill (ColourGradient (Colours::red,
                                       (float) (proportionOfWidth (0.0988f)), (float) (proportionOfHeight (0.4165f)),
                                       Colour (0xff030303),
                                       (float) (proportionOfWidth (0.1728f)), (float) (proportionOfHeight (0.4165f)),
                                       false));
			g.fillRect (proportionOfWidth (0.0000f), proportionOfHeight (0.0000f), proportionOfWidth (0.5000f), proportionOfHeight (1.0000f));
			g.setGradientFill (ColourGradient (Colour (0xff9c9e97),
                                       (float) (proportionOfWidth (0.9053f)), (float) (proportionOfHeight (0.1348f)),
                                       Colour (0xff030303),
                                       (float) (proportionOfWidth (0.9136f)), (float) (proportionOfHeight (0.2818f)),
                                       true));
			g.fillRect (proportionOfWidth (0.5000f), proportionOfHeight (0.0000f), proportionOfWidth (0.5000f), proportionOfHeight (1.0000f));
			break;
		case 16:
			// classic1
			g.fillAll (Colours::black);
			break;
		case 17:
			// classic2
			g.fillAll (Colours::silver);
			break;
		case 18:
			// classic3
			g.fillAll (Colours::white);
			g.setGradientFill (ColourGradient (Colour (0xff030303),
                                       (float) (proportionOfWidth (0.0823f)), (float) (proportionOfHeight (0.5145f)),
                                       Colour (0xff9c9e97),
                                       (float) (proportionOfWidth (0.1564f)), (float) (proportionOfHeight (0.5145f)),
                                       false));
			g.fillRect (proportionOfWidth (0.0000f), proportionOfHeight (0.0000f), proportionOfWidth (1.0000f), proportionOfHeight (1.0000f));
			break;
		case 19:
			// classic4
			g.fillAll (Colours::white);
			g.setGradientFill (ColourGradient (Colour (0xff9c9e97),
                                       (float) (proportionOfWidth (0.1317f)), (float) (proportionOfHeight (0.8208f)),
                                       Colour (0xff030303),
                                       (float) (proportionOfWidth (0.2140f)), (float) (proportionOfHeight (0.8453f)),
                                       true));
			g.fillRect (proportionOfWidth (0.0000f), proportionOfHeight (0.0000f), proportionOfWidth (0.5000f), proportionOfHeight (1.0000f));
			g.setGradientFill (ColourGradient (Colour (0xff9c9e97),
                                       (float) (proportionOfWidth (0.6667f)), (float) (proportionOfHeight (0.1348f)),
                                       Colour (0xff030303),
                                       (float) (proportionOfWidth (0.6914f)), (float) (proportionOfHeight (0.2205f)),
                                       true));
			g.fillRect (proportionOfWidth (0.5000f), proportionOfHeight (0.0000f), proportionOfWidth (0.5000f), proportionOfHeight (1.0000f));
			break;
		case 20:
			// classic5
			g.fillAll (Colours::white);
			g.setGradientFill (ColourGradient (Colour (0xff030303),
                                       (float) (proportionOfWidth (0.0494f)), (float) (proportionOfHeight (0.0613f)),
                                       Colour (0xff9c9e97),
                                       (float) (proportionOfWidth (0.1728f)), (float) (proportionOfHeight (0.6616f)),
                                       true));
			g.fillRect (proportionOfWidth (0.0000f), proportionOfHeight (0.0000f), proportionOfWidth (0.5000f), proportionOfHeight (1.0000f));
			g.setGradientFill (ColourGradient (Colour (0xff030303),
                                       (float) (proportionOfWidth (0.9053f)), (float) (proportionOfHeight (0.1470f)),
                                       Colour (0xff9c9e97),
                                       (float) (proportionOfWidth (0.7737f)), (float) (proportionOfHeight (0.1715f)),
                                       true));
			g.fillRect (proportionOfWidth (0.5000f), proportionOfHeight (0.0000f), proportionOfWidth (0.5000f), proportionOfHeight (1.0000f));
			break;
		default:
			g.fillAll (Colour (0xff131b2b));
			g.setGradientFill (ColourGradient (Colour (0xffcde420),
                                       336.0f, 264.0f,
                                       Colour (0xff131b2b),
                                       760.0f, 480.0f,
                                       false));
			g.fillRect (0, 0, proportionOfWidth (1.0000f), proportionOfHeight (1.0000f));
			break;
	}	
			
}
void SkinWorker::setSkinBackgroundCC(int r)
{
	themeColor = r;

}
